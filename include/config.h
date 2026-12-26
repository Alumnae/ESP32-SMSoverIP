#pragma once

// Optional local overrides (ignored by git):
// Create include/secrets.h with WIFI_SSID, WIFI_PASS, SIM_PIN (optional), etc.
#if __has_include("secrets.h")
#include "secrets.h"
#endif

#ifndef FIRMWARE_VERSION
#define FIRMWARE_VERSION "0.2.88"
#endif

// ---- Wi-Fi credentials (override in include/secrets.h) ----
#ifndef WIFI_SSID
#define WIFI_SSID ""
#endif

#ifndef WIFI_PASS
#define WIFI_PASS ""
#endif

// ---- ISO 7816-3 pinout for 9eSIM eLPA (verified from 9esim/eLPA include/smartcard.h) ----
#ifndef SIM_IO_GPIO
#define SIM_IO_GPIO 11 // C7 - I/O RX (UART_RX on 9eSIM eLPA)
#endif

#ifndef SIM_IO_TX_GPIO
#define SIM_IO_TX_GPIO 17 // C7 - I/O TX (UART_TX on 9eSIM eLPA, -1 for single-wire bitbang)
#endif

#ifndef SIM_CLK_GPIO
#define SIM_CLK_GPIO 12 // C3 - CLK (LEDC clock output)
#endif

#ifndef SIM_RST_GPIO
#define SIM_RST_GPIO 9 // C2 - RST (active LOW)
#endif

#ifndef SIM_VCC_EN_GPIO
#define SIM_VCC_EN_GPIO 45 // C1 - VCC power control (active HIGH)
#endif

#ifndef SIM_VCC_ACTIVE_HIGH
#define SIM_VCC_ACTIVE_HIGH 1
#endif

#ifndef SIM_DETECT_GPIO
#define SIM_DETECT_GPIO 3 // SIM_DC card detect pin
#endif

// Standard ISO 7816-3 default clock:
// 3.5712 MHz / 372 = 9600 bps (exact standard ETU = 104.167 us)
#ifndef SIM_CLK_HZ
#define SIM_CLK_HZ 3571200UL
#endif

#ifndef SIM_PIN
#define SIM_PIN "" // Leave empty if PIN is disabled
#endif

// ---- VoWiFi / ePDG / IMS defaults ----
// If empty, derived automatically from IMSI:
// epdg.epc.mncXXX.mccYYY.pub.3gppnetwork.org
#ifndef EPDG_FQDN_OVERRIDE
#define EPDG_FQDN_OVERRIDE ""
#endif

#ifndef IMS_DOMAIN_OVERRIDE
#define IMS_DOMAIN_OVERRIDE ""
#endif

#ifndef IKE_PORT_INIT
#define IKE_PORT_INIT 500
#endif

#ifndef IKE_PORT_NATT
#define IKE_PORT_NATT 4500
#endif

#ifndef SIP_PORT_DEFAULT
#define SIP_PORT_DEFAULT 5060
#endif

#ifndef SMS_INBOX_MAX
#define SMS_INBOX_MAX 32
#endif
