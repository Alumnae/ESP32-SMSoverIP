# ESP32-SMSoverIP

**独立运行于 ESP32-S3 的纯 Wi-Fi VoWiFi / SMS over IP 与 eUICC LPA 固件（无蜂窝射频、无基带、无需 Linux 主机）。**  
**Standalone ESP32-S3 firmware for Wi-Fi-only VoWiFi / SMS over IP and eUICC LPA management (no cellular RF, no baseband, no Linux host).**

> **当前状态 / Status**: 已在 **ESP32-S3 N16R8 (`9eSIM eLPA v2.0.1`)** 上实测通过两个运营商（`spusu UK 234-40`、`spusu IT 222-56`）：eUICC 切卡、`SWu` IPsec 隧道、IMS SIP 注册、双向真实 SMS（含 OTP 收取）、双向 VoWiFi 通话信令、Telegram 机器人路由均已打通。  
> Verified live on **ESP32-S3 N16R8 (`9eSIM eLPA v2.0.1`)** across two carriers (`spusu UK 234-40`, `spusu IT 222-56`): eUICC profile switching, `SWu` IPsec tunnel, IMS SIP registration, two-way real SMS (including OTPs), two-way VoWiFi call signaling, and Telegram bot routing.

---

## 核心功能 / Features

### 中文
- **硬件直驱 SIM / eUICC（ISO 7816-3 T=0）**：基于 `9eSIM eLPA v2.0.1` 的硬件 `UART1` 半双工驱动（`RX=11`, `TX=17`, `CLK=12`, `RST=9`, `VCC=45`）。
- **GSMA SGP.22 eUICC LPA**：读取 EID、SGP.22 版本、列出 / 启用 / 停用 / 重命名 / 删除 Profile，以及原始 APDU 控制台（Port `:80`）。
- **动态运营商配置（`LittleFS /carriers.tsv`）**：无需重新刷机即可增删改运营商参数（ePDG、IMS 域名、APN、端口、`CERTREQ`/`EAP_ONLY`/`INITIAL_CONTACT`、P-CSCF 属性类型）。
- **独立 `SWu` 隧道**：`IKE_SA_INIT` (DH-14) → `IKE_AUTH` (`EAP-AKA` 严格遵循 FIPS 186-2 `G(t,c)` PRF) → `IPsec ESP` (AES-CBC / HMAC-SHA256) + `DPD` (`exch=37`, `flags=0x28` RFC 7296) + 断线自动重连看门狗（65s 无 RX 自动重启）。
- **IMS SMS over IP**：`SIP REGISTER`（`401` → `REGISTER+AKA` → `200 OK`）、`3GPP RP-DATA / TPDU`（`GSM-7` / `UCS-2`）、从下行短信自动学习 SMSC、3GPP TS 24.341 `RP-ACK`（按 `P-Asserted-Identity`/`From` + `In-Reply-To` 回包）、`LittleFS` 持久化存储、单条删除 / 清空、**CSV (UTF-8 BOM) / Excel (`.xls`) 导出**。
- **VoWiFi 语音信令（无音频/RTP）**：支持来电自动应答 5 秒后挂断并记录主叫号码，以及去电拨号器（对端接听 `200 OK` 后立即 `ACK + BYE`）；内置 `MMTel` + `AMR-WB/AMR` SDP 与快速丢弃非 `5060` 端口 RTP 流量。
- **Telegram Bot 路由**：通过 API Token 或 **二维码配对**（`/start <CODE>`），自动转发来信 / 来电，并支持 `/status`、`/start`、`/stop`、`/profiles`、`/switch <序号|ICCID>`、`/sms <号码> <内容>`（支持完整 Unicode 与 emoji）、`/call <号码>`。
- **多语言 Web UI + NTP 时间戳**：支持 **8 种语言**（Italiano / English / 简体中文 / 繁體中文 / Français / Deutsch / 日本語 / Español），并通过 NTP 输出可读时间戳（`YYYY-MM-DD HH:MM:SS`）。

### English
- **Direct ISO 7816-3 T=0 SIM / eUICC Driver**: Hardware `UART1` half-duplex driver matching the `9eSIM eLPA v2.0.1` pinout (`RX=11`, `TX=17`, `CLK=12`, `RST=9`, `VCC=45`).
- **GSMA SGP.22 eUICC LPA**: Read EID, SGP.22 version, list / enable / disable / nickname / delete profiles, plus raw APDU console on port `:80`.
- **Dynamic Carrier Profiles (`LittleFS /carriers.tsv`)**: Add/edit/delete operator settings without reflashing (ePDG FQDN, IMS domain, APN, init port, `CERTREQ`/`EAP_ONLY`/`INITIAL_CONTACT`, P-CSCF attribute type).
- **Operator-specific IMS settings**: Each carrier profile holds the PANI node ID, `Security-Client` auth/encryption algorithms, initial sec-agree behavior, and SMS service URI. The TSV format stays backward-compatible; see [`config/CARRIER_PROFILE_FORMAT.md`](config/CARRIER_PROFILE_FORMAT.md).
- **Automatic SIM carrier profiles**: SIM MCC/MNC selects from a 43-entry global PLMN catalog; an unlisted SIM gets a generic profile saved to that device's LittleFS on SIM read/start. Catalog entries use standard 3GPP-derived defaults and can be overridden per operator in the Web UI.
- **Standalone `SWu` Tunnel**: `IKE_SA_INIT` (DH-14) → `IKE_AUTH` (`EAP-AKA` with exact FIPS 186-2 `G(t,c)` PRF) → `IPsec ESP` (AES-CBC / HMAC-SHA256) + `DPD` (`exch=37`, `flags=0x28` per RFC 7296) + auto-reconnect watchdog (65s RX silence trigger).
- **IMS SMS over IP**: `SIP REGISTER` (`401` → `REGISTER+AKA` → `200 OK`), `3GPP RP-DATA / TPDU` (`GSM-7` / `UCS-2`), automatic SMSC learning from inbound SMS, 3GPP TS 24.341 `RP-ACK` (`P-Asserted-Identity`/`From` + `In-Reply-To`), persistent `LittleFS` archive, single/bulk delete, and **CSV (UTF-8 BOM) / Excel (`.xls`) export**.
- **VoWiFi Voice Signaling (no RTP audio)**: Auto-answer inbound calls for 5 seconds and log caller ID, plus outbound dialer (immediate `ACK + BYE` on `200 OK`); includes `MMTel` + `AMR-WB/AMR` SDP and fast-drops non-`5060` RTP packets.
- **Telegram Bot Routing**: Pair via API or **QR code** (`/start <CODE>`), auto-forward inbound SMS & calls, and control via `/status`, `/start`, `/stop`, `/profiles`, `/switch <index|iccid>`, `/sms <number> <text>` (full Unicode & emoji), `/call <number>`.
- **8-Language Web UI + NTP Timestamps**: Italiano, English, 简体中文, 繁體中文, Français, Deutsch, 日本語, Español, with human-readable NTP timestamps (`YYYY-MM-DD HH:MM:SS`).

---

## 架构 / Architecture

```text
[Physical SIM / eUICC (ISO 7816-3 T=0)]
         │  RX=11 / TX=17 / CLK=12 / RST=9 / VCC=45
         ▼
[ESP32-S3 N16R8 (16 MB Flash / 8 MB PSRAM)]
  ├─ sim_iso7816.{h,cpp}      ISO 7816-3 half-duplex UART1 + USIM EF + AUTHENTICATE
  ├─ euicc_lpa.{h,cpp}        GSMA SGP.22 LPA (ES10c over logical channel)
  ├─ carrier_profiles.{h,cpp} LittleFS dynamic carrier profiles (/carriers.tsv)
  ├─ swu_ike.{h,cpp}          IKEv2 + EAP-AKA (FIPS 186-2) + ESP + DPD (0x28) + watchdog
  ├─ ims_sip.{h,cpp}          SIP REGISTER/AKA, MESSAGE, RP-ACK, INVITE/ACK/BYE (MMTel)
  ├─ sms_tpdu.{h,cpp}         3GPP RP-DATA / TPDU (GSM-7 & UCS-2) + 00->+ normalization
  ├─ sms_store.{h,cpp}        Persistent LittleFS SMS archive (/sms.tsv)
  ├─ telegram_bot.{h,cpp}     Telegram Bot API routing & QR pairing (/telegram.tsv)
  └─ web_ui.{h,cpp}           Port :80 Web UI (8 langs, CSV/XLS export, dialer, APDU)
         │  Wi-Fi 2.4 GHz (STA / SoftAP fallback)
         ▼
[Carrier ePDG / IMS Core] ──► SMS (UTF-8) & VoWiFi Call Signaling & Telegram
```

---

## 目录结构 / Project Structure

- `platformio.ini` — PlatformIO build config for ESP32-S3 N16R8 (`16MB` flash).
- `include/config.h` — Pinout & Wi-Fi/SIM defaults (override via gitignored `include/secrets.h`).
- `src/` — Standalone firmware modules (see diagram above).
- `REFERENCES.md` — Open-source references (ZH + EN) and carrier parameters checklist.
- `.gitignore` — Excludes `.pio/`, `refs/`, `include/secrets.h`, APDU logs, and SIM dumps.

---

## 一键刷机（免编译） / One-Click Flashing (Prebuilt)

从 [GitHub Releases](https://github.com/Alumnae/ESP32-SMSoverIP/releases/latest) 下载完整镜像或刷机 ZIP（**ESP32-S3 N16R8, 16MB Flash**）。

Download the merged image or flashing ZIP from [GitHub Releases](https://github.com/Alumnae/ESP32-SMSoverIP/releases/latest) for the **ESP32-S3 N16R8 with 16 MB flash**. Extract the ZIP before running the scripts below.

### macOS / Linux
```shell
./flash/flash_mac_linux.sh                     # 自动探测串口 / auto-detect port
./flash/flash_mac_linux.sh /dev/cu.usbserial-310   # 或指定串口 / or specify port
```

### Windows
双击运行 `flash\flash_windows.bat`（或在终端执行 `flash\flash_windows.bat COM3`）。  
Double-click `flash\flash_windows.bat` (or run `flash\flash_windows.bat COM3`).

### 单文件烧录 / Merged Single-Image Flash (`0x0`)
```shell
esptool --chip esp32s3 --port <PORT> --baud 230400 write-flash -z 0x0 esp32s3_smsoverip_merged.bin
```

| 文件 / File | 地址 / Offset |
| --- | --- |
| `flash/bootloader.bin` | `0x0000` |
| `flash/partitions.bin` | `0x8000` |
| `flash/boot_app0.bin` | `0xe000` |
| `flash/firmware.bin` | `0x10000` |
| `esp32s3_smsoverip_merged.bin` | `0x0000` (单文件合并镜像 / single merged image) |

> 刷机后首次启动若无已保存 Wi-Fi 凭据，会自动开启 SoftAP **`ESP32-SMSoverIP`**，访问 `http://192.168.4.1/`。若已连接路由器，请在路由器后台查看分配的 IP 并访问 `http://<ESP32_IP>/`。  
> If no Wi-Fi credentials are stored in NVS, the board starts SoftAP **`ESP32-SMSoverIP`** at `http://192.168.4.1/`. Otherwise open `http://<ESP32_IP>/`.

---

## SIP IMEI

Open **Operators → IMEI SIP del dispositivo** in the web panel and enter your device's 15-digit IMEI. Click **Salva IMEI** and restart VoWiFi to use it on the next IMS registration. The ESP32 stores the value in its local NVS configuration and uses it across carrier profiles.

An empty field removes the stored IMEI and omits the IMEI-based `+sip.instance` parameter. The firmware formats configured values as an [RFC 7254 IMEI URN](https://www.rfc-editor.org/rfc/rfc7254.html).

## 编译与烧录 / Build & Flash

```shell
# Build / 编译
uvx --from platformio pio run

# Flash / 烧录（替换为实际串口 / replace with your serial port）
uvx --from platformio pio run -t upload --upload-port /dev/cu.usbserial-310
```

> Wi-Fi 凭据既可写入 `include/secrets.h`（`WIFI_SSID` / `WIFI_PASS`），也可直接使用 NVS 已保存凭据；连接失败时自动启动 SoftAP `ESP32-SMSoverIP`。  
> Wi-Fi credentials can be placed in `include/secrets.h` (`WIFI_SSID` / `WIFI_PASS`) or loaded from saved NVS; if STA fails, it falls back to SoftAP `ESP32-SMSoverIP`.

---

## 常用 Web API / Key Web APIs (`:80`)

| Endpoint | Method | 说明 / Description |
| --- | --- | --- |
| `/api/status` | GET | EID, ATR, ICCID, IMSI, MCC/MNC, SMSC, ePDG, IMS domain, IP, heap |
| `/api/profiles` | GET | List eUICC profiles (`/enable`, `/disable`, `/nickname`, `/delete` via POST) |
| `/api/sim/reset` | POST | Cold-reset SIM and re-read USIM identity |
| `/api/apdu` | POST | Send raw T=0 APDU (`apdu=<HEX>`) |
| `/api/vowifi/start` \| `/stop` | POST | Start/stop `SWu` tunnel (optional `epdg=<override>`) |
| `/api/sms` | GET | SWu/IMS/MSISDN status, diagnostics, and stored SMS list |
| `/api/sms/send` | POST | Send SMS (`to`, `text`, optional `smsc`) |
| `/api/sms/delete` \| `/clear` | POST | Delete a single SMS (`id`) or clear all |
| `/api/sms/export?fmt=csv\|xls` | GET | Export SMS archive as UTF-8 CSV or Excel SpreadsheetML |
| `/api/calls` \| `/dial` \| `/hangup` | GET/POST | Call log, outbound `INVITE` (auto-BYE on answer), manual hangup |
| `/api/carriers` \| `/save` \| `/delete` | GET/POST | Manage dynamic carrier profiles in `LittleFS` |
| `/api/telegram` \| `/save` \| `/pair` \| `/test` | GET/POST | Configure Telegram bot, generate QR pairing URL, send test |

---

## 安全说明 / Security

- **切勿**将 `AUTHENTICATE` / APDU 接口暴露到公网。 / **Never** expose the raw APDU / `AUTHENTICATE` endpoint to the public Internet.
- **切勿**提交 `IMSI`、`ICCID`、`EID`、`Ki`、`OPc`、Wi-Fi 密码、Telegram Bot Token 或抓包日志。 / **Never** commit `IMSI`, `ICCID`, `EID`, `Ki`, `OPc`, Wi-Fi credentials, Telegram bot tokens, or APDU/pcap logs.
- 仅使用本人合法持有的 SIM / eUICC。 / Use only SIM / eUICC cards you own.
