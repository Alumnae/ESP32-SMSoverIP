# References — ESP32-SMSoverIP

参考资料与开源项目清单（纯 Wi-Fi / VoWiFi / IMS SMS over IP，**不使用蜂窝射频**）。  
Reference list and open-source projects for Wi-Fi-only VoWiFi / IMS SMS over IP (**no cellular RF**).

---

## 实现路线与结果 / Roadmap & Status

- **Step 1（主机协同参考 / Host-assisted reference）**：ESP32 连接运行 [NekokoLPA2](https://github.com/iebb/NekokoLPA2) 的主机验证协议细节（已完成分析与对照）。 / Analyzed `NekokoLPA2` and other user-space stacks as protocol references.
- **Step 2（ESP32 独立运行 / Standalone ESP32-S3 — ✅ 已完成 / Completed）**：SIM/eUICC 直插板载卡槽，纯片上协议栈：`ISO 7816-3 T=0` → `GSMA SGP.22 LPA` → `IKEv2 + EAP-AKA (FIPS 186-2)` → `IPsec ESP (UDP/4500 NAT-T) + DPD (0x28)` → `SIP REGISTER / MESSAGE / INVITE / BYE` → `3GPP RP-DATA / TPDU`（`GSM-7` / `UCS-2` ↔ UTF-8）。

---

## 开源参考项目 / Open-Source References

### 1. 桌面 / 用户态 VoWiFi + IMS / Desktop & User-Space VoWiFi + IMS

| 项目 / Project | 语言 / 平台 / Stack | 用途与参考点 / Notes |
| --- | --- | --- |
| [iebb/NekokoLPA2](https://github.com/iebb/NekokoLPA2) | Dart / 原生 (Linux, macOS, Windows, iOS) | 核心参考：`docs/desktop-ims.md`、`docs/ios-vowifi.txt`、`lib/vowifi_sms/`（`eap_aka_codec`、`ike_auth_codec`、`ims_digest`、`sms_codec`、`epdg_tunnel`、`vowifi_sms_client_io`）。Key reference for FIPS 186-2 PRF, IKEv2 `AUTH` method 2, IMS Digest AKA (raw binary `RES`), `RP-ACK` routing, and 3GPP TS 24.341 `MESSAGE` headers. |
| [deeeeeeeeap/shannon-ims](https://github.com/Proletariuss/shannon-ims) | Go | 参考 `vowifi-go/` 的 `carrier.go`、`ikev2/payload_cp.go`（P-CSCF 属性 `20`）、`payload_auth.go`、`epdg_dns.go`。Reference for `CP` attributes and carrier profiles. |
| [jerom311/Ubtouch-Vowifi](https://github.com/jerom311/Ubtouch-Vowifi) | 用户态 (Ubuntu Touch) | 纯用户态 Wi-Fi Calling 引擎（IKEv2/IPsec + EAP-AKA + IMS 注册 + 通话/短信）。User-space VoWiFi state-machine reference. |
| [pagecat/vowifi_gateway](https://github.com/pagecat/vowifi_gateway) | Python (Linux + PC/SC) | 纯 Python SWu IKEv2/IPsec 客户端连接 ePDG + Asterisk/PJSIP IMS 网关。Python SWu reference. |
| [selvakn/gsm-sip-bridge](https://github.com/selvakn/gsm-sip-bridge) | Rust | VoWiFi / VoLTE 到 SIP 桥接器及短信转发参考。VoWiFi/IMS bridge and SMS forwarding reference. |
| [derpyspike/dongie-ims](https://github.com/derpyspike/dongie-ims) | Linux / OpenStick | VoWiFi 注册与 Web 短信 UI 参考。Web SMS UI & event flow reference. |
| `https://github.com/dmitzsaz/vowifi-sms` | Reference | 用户最初指定的 VoWiFi / IMS 短信客户端参考项目。Initial user-suggested reference. |

### 2. SWu / IKEv2 / EAP-AKA 调试 / Debugging

| 项目 / Project | 语言 / Stack | 用途与参考点 / Notes |
| --- | --- | --- |
| [fasferraz/SWu-IKEv2](https://github.com/fasferraz/SWu-IKEv2) | Python | SWu 客户端模拟器（PC/SC / `AT+CSIM`），用于 ePDG 握手抓参及 `DEVICE_IDENTITY` 参考。SWu dialer & `DEVICE_IDENTITY` reference. |
| [fasferraz/NWu-Non3GPP-5GC](https://github.com/fasferraz/NWu-Non3GPP-5GC) | Python | NWu / SWu IKEv2/IPsec SA 协商调试工具。IKEv2 SA negotiation helper. |

### 3. ESP32 / 硬件与 ISO 7816-3 / Hardware & Smartcard

| 项目 / Project | 语言 / 平台 / Stack | 用途与参考点 / Notes |
| --- | --- | --- |
| [9esim/eLPA](https://github.com/9esim/eLPA) | C/C++ (ESP32-S3) | **`9eSIM eLPA v2.0.1` 引脚与 `UART1` 半双工驱动真值来源**（`RX=11`, `TX=17`, `CLK=12`, `RST=9`, `VCC=45`）。Source of truth for board pinout and ISO 7816-3 wiring. |
| [9esim/MiniToolFirmware](https://github.com/9esim/MiniToolFirmware) | C/C++ (ESP32) | 配套小工具固件参考。Companion hardware firmware reference. |
| [cyyself/freeEUICC-HW](https://github.com/cyyself/freeEUICC-HW) | C/C++ (ESP32-S3 / C6) | ISO 7816-3（T=0 / T=1）与 USB CCID 时序参考。Timing and CCID reference. |
| [ANSSI-FR/Open-ISO7816-Stack](https://github.com/ANSSI-FR/Open-ISO7816-Stack) | C | 读卡器端 ISO 7816-3 协议栈参考。Reader-side ISO 7816-3 reference. |

### 4. 核心网测试与易混淆项目 / Core Network Testing & Disambiguation

- **服务端测试 / Core testing**: [hw5773/vowifi-core-network](https://github.com/hw5773/vowifi-core-network), Osmocom `osmo-epdg`.
- **注意区分 / Do not confuse**: 诸如 `listeng/smsforwarder-esp32`、`FranzTscharf/TTGO_T-CALL_ESP32_SMS_Receive_Send` 等项目依赖 4G/GSM 蜂窝模组射频，**不包含** ePDG / IMS 协议栈。Cellular-modem-based forwarders do not implement SWu/IMS.

---

## 3GPP 标准要点 / Key 3GPP & IETF Standards

- **RFC 7296** — IKEv2 (`INFORMATIONAL exch=37` DPD responses from original initiator must keep `I` flag set → `flags=0x28`).
- **RFC 4187** — `EAP-AKA` key derivation (must use unpadded FIPS 186-2 SHA-1 compression `G(t,c)` + `(x + w + 1) mod 2^160`).
- **RFC 4303 / 3948** — IPsec ESP over UDP/4500 NAT-T.
- **RFC 3310 / 7616** — IMS Digest AKA (use raw binary `RES` octets, not hex string).
- **3GPP TS 24.302** — Untrusted non-3GPP access (`SWu`), `P_CSCF_IP4_ADDRESS` (`20`), optional `DEVICE_IDENTITY` (`IMEI`/`IMEISV`).
- **3GPP TS 24.229 / 24.341** — IMS SIP registration (`+g.3gpp.smsip`, `MMTel` `icsi-ref`) and SMS over IP (`RP-DATA` / `RP-ACK` with `P-Asserted-Identity`/`From` + `In-Reply-To`).
- **GSMA SGP.22** — eUICC LPA (`TERMINAL CAPABILITIES` + logical channel `00 70 00 00 01` + `SELECT ISD-R` + `STORE DATA`).
