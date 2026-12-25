# Carrier Behavior Models (Live-Analyzed)

Summary of protocol behaviors discovered and verified on hardware, reusable as templates when onboarding new VoWiFi/IMS operators.

## 1. Plain SIP over SWu IPsec (`spusu` model)
- **Operators verified**: `spusu UK (234-40)`, `spusu Italy (222-56)`.
- **SWu (IKEv2)**: Standard `epdg.epc.mncXXX.mccYYY.pub.3gppnetwork.org`, UDP `500` → NAT-T `4500`, EAP-AKA, `DPD exch=37` replies with `flags=0x28`.
- **IMS/SIP**: No `sec-agree` / no inner `ipsec-3gpp` SA required. Plaintext SIP over UDP `5060` inside the SWu ESP tunnel.
- **Capabilities verified**: `200 OK [REGISTER]`, SMS RX/TX (incl. GSM-7, UCS-2, CJK & emoji), inbound/outbound calls (with RTP fast-drop).

## 2. `sec-agree` + Gm IPsec ESP + Inbound TCP (`Vodafone UK / VOXI` model)
- **Operators verified**: `VOXI UK / Vodafone UK (234-15)`.
- **SWu (IKEv2)**: Standard ePDG pool (`88.82.11.208`, `88.82.11.221`, `148.252.188.96`). Some ePDGs send responder nonce `Nr > 64 B` (buffer must hold up to `256 B`, RFC 7296).
- **SPI filtering**: Strict `SPI_I`/`SPI_R` matching required so stale UDP/4500 DPD packets do not overwrite `_spiR`.
- **IMS `REGISTER`**:
  - Unprotected `REGISTER` returns `421 Extension Required (Require: sec-agree)`.
  - Requires `Security-Client: ipsec-3gpp;prot=esp;mod=trans;alg=hmac-sha-1-96;ealg=aes-cbc;...`, `+sip.instance="<urn:gsma:imei:...>"`, `i-wlan-node-id=001122334455`, and randomized 6-digit `spi-c`/`spi-s`.
  - Keep `REGISTER+AKA` compact (RFC 3261 `v/f/t/i/m/l`) so double encapsulation (**Gm ESP + SWu ESP + UDP/4500**) stays under MTU.
- **Gm IPsec ESP**: `AES-128-CBC` (`CK`) + `HMAC-SHA-1-96` (`IK`) transport mode inside SWu.
- **Inbound TCP on Gm**: `INVITE` and `MESSAGE` arrive over TCP (`nh=6`) inside Gm ESP toward UE `port-s`. Answer `200 OK` and `RP-ACK` over that same TCP connection to stop SMS retransmissions.
- **SMS defaults**: `smscOverride` = `+447785016005`, `smsTargetUri` = `tel:+447785016005`.
- **Capabilities verified**: `TUNNEL_UP`, `200 OK [REGISTER]`, `REGISTER` refresh, inbound calls (`answered (5s)`), SMS RX (with dedup + TCP `RP-ACK`).
- **Open note**: Outbound `INVITE` and `OPTIONS` over UDP SA1 received no reply on `10.128.120.82:50600` (next check: outbound TCP over Gm ESP or `port-s` in `Via`).

## 3. `sec-agree` + Gm IPsec ESP + Minimal `INVITE` (`Vodafone Italy` model)
- **Operators verified**: `Vodafone Italy (222-10)`.
- **SWu (IKEv2)**: ePDGs `91.81.133.32` / `91.81.133.33`.
- **IMS `REGISTER`**:
  - Unprotected `REGISTER` returns `421 Extension Required (Require: sec-agree)`.
  - `401 Unauthorized` sends a **folded multi-line** `WWW-Authenticate` header (RFC 3261 §7.3.1); unfolding continuation lines is required to extract `nonce`/`algorithm`/`qop`/`opaque`.
  - `Security-Server` uses `alg=hmac-sha-1-96; ealg=aes-cbc` on `port-s=9900`/`9901`.
  - The protected second `REGISTER+AKA` **must** use UE `port-s` (`31200`) in `Via:` and `Contact:`.
  - `200 OK [REGISTER]` includes `Path` (with `ottag=ue_term`, for inbound routing) and **no** `Service-Route`. Do **not** copy `Path` into `Route:` for outbound `INVITE`.
- **IMS `INVITE` (outbound)**:
  - Must use protected UE `port-s` (`31200`) in `Via:` and `Contact:`.
  - Must omit `Require/Proxy-Require: sec-agree`, `Security-Verify`, `P-Access-Network-Info`, `Supported: precondition, 100rel`, and `P-Early-Media` — otherwise P-CSCF replies `503 Service Unavailable` with only a `Date:` header.
  - Minimal compact `INVITE` (`~569 B`) verified live: `100 Trying` → `183 Session Progress` + live inbound RTP audio.
- **Carrier Bundle findings (`Vodafone_it_69.0`)**:
  - `IMSConfig.SMS.enableInNonVoLTEMode = False` (no SMS over IP in VoWiFi/non-VoLTE mode).
  - `IMSConfig.Signaling.AlwaysAddSipInstance = True`, `Preconditions = Supported`, `SupportPEarlyMediaHeader = True`, `AdditionalContactParams = +g.3gpp.mid-call;+g.3gpp.srvcc-alerting`, `DefaultAuthAlgorithm = AKAv1-MD5`, `UseIPSec = True`.
  - `IMSConfig.Media.AudioCodecs`: `EVS` (`109`, `nb-swb`, `5.9-24.4`), `IncludeSDPMaxRed = True` (`max-red=220`), `EnableBandwidthSpecifiers = True`.
  - `IMSConfig.EnableWiFiCallingWithoutEntitlement = True`.
  - `VoicemailPilotNumber = 42020`.
