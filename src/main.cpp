#include <Arduino.h>
#include <WiFi.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "carrier_profiles.h"
#include "config.h"
#include "euicc_lpa.h"
#include "ims_sip.h"
#include "mbedtls/base64.h"
#include "sim_iso7816.h"
#include "sms_store.h"
#include "sms_tpdu.h"
#include "swu_ike.h"
#include "telegram_bot.h"
#include "web_ui.h"

static SimIso7816 g_sim(SIM_IO_GPIO, SIM_CLK_GPIO, SIM_RST_GPIO,
                        SIM_VCC_EN_GPIO, SIM_VCC_ACTIVE_HIGH != 0);
static SimIdentity g_id;
static EuiccLpa g_lpa(g_sim);
static EuiccInfo g_euicc;
static SwuIkeClient g_swu(g_sim);
static ImsSipClient g_ims;
static SmsStore g_smsStore;
static CarrierProfileManager g_carriers;
static TelegramBot g_tg;
static WebUiServer g_web(g_sim, g_lpa, g_id, g_euicc, g_swu, g_ims, g_smsStore, g_carriers);

static uint8_t g_rpMsgRef = 1;
static uint8_t g_tpMsgRef = 1;
static char g_cmdBuf[256];
static size_t g_cmdLen = 0;
static bool g_sipRegSent = false;
static uint32_t g_sipNc = 1;
static char g_sipCnonce[16] = "a1b2c3d4";

// Lightweight VoWiFi voice call state machine (signaling only, no RTP audio).
enum class CallState : uint8_t { NONE = 0, IN_ANSWERED, OUT_CALLING };

struct ActiveCall {
    CallState state = CallState::NONE;
    char peer[32] = {0};
    char callId[80] = {0};
    char reqUri[160] = {0};
    char toHdr[192] = {0};
    char fromHdr[192] = {0};
    char fromTag[16] = {0};
    uint32_t inviteCseq = 0;
    uint32_t hangupAtMs = 0;
};

struct CallLogEntry {
    bool outgoing = false;
    char peer[32] = {0};
    char status[32] = {0};
    char ts[20] = {0};
};

static ActiveCall g_call;
static CallLogEntry g_callLog[16];
static size_t g_callLogCount = 0;

String appNowTimestamp() {
    time_t now = time(nullptr);
    struct tm tmNow;
    if (now > 1700000000 && localtime_r(&now, &tmNow)) {
        char buf[24];
        snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
                 tmNow.tm_year + 1900, tmNow.tm_mon + 1, tmNow.tm_mday,
                 tmNow.tm_hour, tmNow.tm_min, tmNow.tm_sec);
        return String(buf);
    }
    uint32_t s = millis() / 1000UL;
    uint32_t h = s / 3600UL;
    uint32_t m = (s % 3600UL) / 60UL;
    uint32_t sec = s % 60UL;
    char buf[20];
    snprintf(buf, sizeof(buf), "%02lu:%02lu:%02lu",
             static_cast<unsigned long>(h),
             static_cast<unsigned long>(m),
             static_cast<unsigned long>(sec));
    return String(buf);
}

static void recordCall(bool outgoing, const char *peer, const char *status) {
    if (g_callLogCount == 16) {
        memmove(g_callLog, g_callLog + 1, sizeof(CallLogEntry) * 15);
        g_callLogCount = 15;
    }
    CallLogEntry &e = g_callLog[g_callLogCount++];
    e.outgoing = outgoing;
    snprintf(e.peer, sizeof(e.peer), "%s", (peer && peer[0]) ? peer : "unknown");
    snprintf(e.status, sizeof(e.status), "%s", (status && status[0]) ? status : "");
    String ts = appNowTimestamp();
    snprintf(e.ts, sizeof(e.ts), "%s", ts.c_str());
}

bool appHangupCall() {
    if (g_call.state == CallState::NONE || g_swu.state() != SwuState::TUNNEL_UP) {
        g_call = ActiveCall{};
        return false;
    }
    static char byeBuf[896];
    String innerStr = g_swu.innerIp().toString();
    size_t n = g_ims.buildBye(g_id, innerStr.c_str(), g_call.reqUri,
                              g_call.toHdr, g_call.fromHdr, g_call.callId,
                              byeBuf, sizeof(byeBuf));
    bool ok = false;
    if (n > 0) {
        ok = g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060,
                                   reinterpret_cast<const uint8_t *>(byeBuf), n);
        if (ok) g_swu.appendDiag("CALL TX BYE");
    }
    g_call = ActiveCall{};
    return ok;
}

bool appDialCall(const char *to) {
    if (!to || !to[0] || !g_ims.isRegistered() || g_swu.state() != SwuState::TUNNEL_UP) {
        return false;
    }
    static char invBuf[1280];
    String innerStr = g_swu.innerIp().toString();
    char callId[80] = {0};
    uint32_t fromTag = 0;
    uint32_t cseq = 0;
    size_t n = g_ims.buildInvite(g_id, innerStr.c_str(), to, callId, sizeof(callId),
                                 fromTag, cseq, invBuf, sizeof(invBuf));
    if (n == 0) return false;
    if (!g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060,
                               reinterpret_cast<const uint8_t *>(invBuf), n)) {
        return false;
    }
    g_call = ActiveCall{};
    g_call.state = CallState::OUT_CALLING;
    snprintf(g_call.peer, sizeof(g_call.peer), "%s", to);
    snprintf(g_call.callId, sizeof(g_call.callId), "%s", callId);
    snprintf(g_call.reqUri, sizeof(g_call.reqUri), "sip:%s@%s;user=phone", to, g_id.imsDomain);
    snprintf(g_call.fromTag, sizeof(g_call.fromTag), "%08lx", static_cast<unsigned long>(fromTag));
    snprintf(g_call.fromHdr, sizeof(g_call.fromHdr), "<sip:%s@%s>;tag=%s",
             g_id.imsi, g_id.imsDomain, g_call.fromTag);
    g_call.inviteCseq = cseq;
    recordCall(true, to, "calling");
    g_swu.appendDiag("CALL TX INVITE");
    return true;
}

String appGetCallsJson() {
    const char *st = (g_call.state == CallState::IN_ANSWERED) ? "IN_ANSWERED"
                   : (g_call.state == CallState::OUT_CALLING) ? "OUT_CALLING" : "IDLE";
    String out = "{\"state\":\"" + String(st) + "\",\"peer\":\"" + String(g_call.peer) + "\",\"calls\":[";
    for (size_t i = 0; i < g_callLogCount; ++i) {
        if (i > 0) out += ",";
        const CallLogEntry &e = g_callLog[i];
        out += "{\"outgoing\":" + String(e.outgoing ? "true" : "false") +
               ",\"peer\":\"" + String(e.peer) +
               "\",\"status\":\"" + String(e.status) +
               "\",\"timestamp\":\"" + String(e.ts) + "\"}";
    }
    out += "]}";
    return out;
}

static void sendInitialSipRegister() {
    if (g_swu.state() != SwuState::TUNNEL_UP || g_swu.pcscfIp() == IPAddress(0, 0, 0, 0)) return;
    static char sipBuf[1024];
    String innerStr = g_swu.innerIp().toString();
    size_t n = g_ims.buildRegister(g_id, innerStr.c_str(), nullptr, nullptr, nullptr, nullptr, 0,
                                   sipBuf, sizeof(sipBuf));
    if (n > 0) {
        g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060,
                              reinterpret_cast<const uint8_t *>(sipBuf), n);
        g_swu.appendDiag("SIP TX REGISTER");
    }
}

static void onEspInnerIpPacket(const uint8_t *ip, size_t len) {
    if (!ip || len < 28) return;
    if ((ip[0] >> 4) != 4 || ip[9] != 17) return; // IPv4 UDP only
    size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
    if (ihl < 20 || ihl + 8 > len) return;

    const uint8_t *udp = ip + ihl;
    uint16_t dstPort = static_cast<uint16_t>((udp[2] << 8) | udp[3]);
    if (dstPort != 5060) return; // Fast-drop RTP/media packets so calls cannot stall SIP.
    uint16_t udpLen = static_cast<uint16_t>((udp[4] << 8) | udp[5]);
    if (udpLen < 8 || ihl + udpLen > len) return;
    const uint8_t *payload = udp + 8;
    size_t payloadLen = udpLen - 8;
    if (payloadLen < 12) return;

    static char msg[1400];
    size_t copyLen = (payloadLen < sizeof(msg) - 1) ? payloadLen : (sizeof(msg) - 1);
    memcpy(msg, payload, copyLen);
    msg[copyLen] = '\0';

    if (strncmp(msg, "SIP/2.0 ", 8) == 0) {
        char statusLine[48] = {0};
        const char *eol = strchr(msg, '\r');
        size_t sl = eol ? static_cast<size_t>(eol - msg) : 24;
        if (sl >= sizeof(statusLine)) sl = sizeof(statusLine) - 1;
        memcpy(statusLine, msg, sl);
        char d[80];
        snprintf(d, sizeof(d), "SIP RX %s", statusLine + 8);
        g_swu.appendDiag(d);

        // Handle outbound INVITE responses (auto-ACK + immediate BYE on 200 OK).
        char cseqHdr[64] = {0};
        char cidHdr[80] = {0};
        ImsSipClient::extractHeaderValue(msg, "CSeq", cseqHdr, sizeof(cseqHdr));
        ImsSipClient::extractHeaderValue(msg, "Call-ID", cidHdr, sizeof(cidHdr));
        if (g_call.state == CallState::OUT_CALLING &&
            strstr(cseqHdr, "INVITE") != nullptr &&
            strcmp(cidHdr, g_call.callId) == 0) {
            int code = atoi(msg + 8);
            if (code >= 200) {
                char toHdr[192] = {0};
                char contactHdr[192] = {0};
                char reqUri[160] = {0};
                ImsSipClient::extractHeaderValue(msg, "To", toHdr, sizeof(toHdr));
                if (ImsSipClient::extractHeaderValue(msg, "Contact", contactHdr, sizeof(contactHdr))) {
                    ImsSipClient::extractSipUri(contactHdr, reqUri, sizeof(reqUri));
                }
                if (reqUri[0] == '\0') snprintf(reqUri, sizeof(reqUri), "%s", g_call.reqUri);
                snprintf(g_call.toHdr, sizeof(g_call.toHdr), "%s", toHdr);
                snprintf(g_call.reqUri, sizeof(g_call.reqUri), "%s", reqUri);

                static char ackBuf[768];
                String innerStr = g_swu.innerIp().toString();
                size_t aLen = g_ims.buildAck(g_id, innerStr.c_str(), g_call.reqUri,
                                             g_call.toHdr, g_call.fromTag, g_call.callId,
                                             g_call.inviteCseq, ackBuf, sizeof(ackBuf));
                if (aLen > 0) {
                    g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060,
                                          reinterpret_cast<const uint8_t *>(ackBuf), aLen);
                }
                if (code == 200) {
                    recordCall(true, g_call.peer, "answered->BYE");
                    g_swu.appendDiag("CALL 200 OK -> auto-BYE");
                    appHangupCall();
                } else {
                    char st[24];
                    snprintf(st, sizeof(st), "failed (%d)", code);
                    recordCall(true, g_call.peer, st);
                    g_call = ActiveCall{};
                }
                return;
            }
            return;
        }
        if (strstr(cseqHdr, "INVITE") != nullptr || strstr(cseqHdr, "BYE") != nullptr) {
            return; // Do not confuse call responses with REGISTER responses.
        }

        SipAuthChallenge ch;
        g_ims.handleSipResponse(msg, ch);
        if (ch.valid && ch.nonce[0] != '\0') {
            uint8_t rawNonce[96] = {0};
            size_t rawLen = 0;
            if (mbedtls_base64_decode(rawNonce, sizeof(rawNonce), &rawLen,
                                      reinterpret_cast<const unsigned char *>(ch.nonce),
                                      strlen(ch.nonce)) == 0 && rawLen >= 32) {
                SimAuthResult auth;
                if (!g_sim.authenticate3g(rawNonce, rawNonce + 16, auth)) {
                    g_sim.selectUsimAid(g_id);
                    g_sim.authenticate3g(rawNonce, rawNonce + 16, auth);
                }
                char uri[96];
                snprintf(uri, sizeof(uri), "sip:%s", g_id.imsDomain);
                char username[96];
                snprintf(username, sizeof(username), "%s@%s", g_id.imsi, g_id.imsDomain);
                char respHex[65] = {0};
                const char *selQop = "";
                bool isAuts = (auth.syncFailure && auth.autsLen == 14);
                char autsB64[32] = {0};
                if (isAuts) {
                    size_t bLen = 0;
                    mbedtls_base64_encode(reinterpret_cast<unsigned char *>(autsB64), sizeof(autsB64),
                                          &bLen, auth.auts, 14);
                }
                if (auth.ok || isAuts) {
                    if (ImsSipClient::computeDigestResponse(ch, username, "REGISTER", uri,
                                                            auth.res, auth.resLen,
                                                            nullptr, 0,
                                                            g_sipCnonce, g_sipNc, isAuts,
                                                            respHex, sizeof(respHex), selQop)) {
                        static char sipBuf[1200];
                        String innerStr = g_swu.innerIp().toString();
                        size_t n = g_ims.buildRegister(g_id, innerStr.c_str(), &ch, respHex,
                                                       isAuts ? autsB64 : nullptr,
                                                       g_sipCnonce, g_sipNc++,
                                                       sipBuf, sizeof(sipBuf));
                        if (n > 0) {
                            g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060,
                                                  reinterpret_cast<const uint8_t *>(sipBuf), n);
                            g_swu.appendDiag(isAuts ? "SIP TX REGISTER+AUTS" : "SIP TX REGISTER+AKA");
                        }
                    }
                } else {
                    g_swu.appendDiag("SIP AKA SIM AUTH FAIL");
                }
            } else {
                g_swu.appendDiag("SIP 401 nonce decode fail");
            }
        }
    } else if (strncmp(msg, "INVITE ", 7) == 0) {
        char caller[32] = {0};
        ImsSipClient::extractCallerNumber(msg, caller, sizeof(caller));
        String innerStr = g_swu.innerIp().toString();
        static char respBuf[1024];
        char toTag[16];
        snprintf(toTag, sizeof(toTag), "%08lx", static_cast<unsigned long>(esp_random()));

        size_t rLen = ImsSipClient::buildSimpleResponse(msg, 100, "Trying", innerStr.c_str(), false, nullptr, respBuf, sizeof(respBuf));
        if (rLen > 0) g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060, reinterpret_cast<const uint8_t *>(respBuf), rLen);

        rLen = ImsSipClient::buildSimpleResponse(msg, 180, "Ringing", innerStr.c_str(), false, toTag, respBuf, sizeof(respBuf));
        if (rLen > 0) g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060, reinterpret_cast<const uint8_t *>(respBuf), rLen);

        rLen = ImsSipClient::buildSimpleResponse(msg, 200, "OK", innerStr.c_str(), true, toTag, respBuf, sizeof(respBuf));
        if (rLen > 0) g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060, reinterpret_cast<const uint8_t *>(respBuf), rLen);

        g_call = ActiveCall{};
        g_call.state = CallState::IN_ANSWERED;
        g_call.hangupAtMs = millis() + 5000UL;
        snprintf(g_call.peer, sizeof(g_call.peer), "%s", caller[0] ? caller : "unknown");
        ImsSipClient::extractHeaderValue(msg, "Call-ID", g_call.callId, sizeof(g_call.callId));
        char contactHdr[192] = {0};
        if (ImsSipClient::extractHeaderValue(msg, "Contact", contactHdr, sizeof(contactHdr))) {
            ImsSipClient::extractSipUri(contactHdr, g_call.reqUri, sizeof(g_call.reqUri));
        }
        char origFrom[192] = {0}, origTo[192] = {0};
        ImsSipClient::extractHeaderValue(msg, "From", origFrom, sizeof(origFrom));
        ImsSipClient::extractHeaderValue(msg, "To", origTo, sizeof(origTo));
        if (g_call.reqUri[0] == '\0') ImsSipClient::extractSipUri(origFrom, g_call.reqUri, sizeof(g_call.reqUri));
        // For our subsequent BYE, swap From/To.
        snprintf(g_call.toHdr, sizeof(g_call.toHdr), "%s", origFrom);
        if (strstr(origTo, "tag=") == nullptr) {
            snprintf(g_call.fromHdr, sizeof(g_call.fromHdr), "%s;tag=%s", origTo, toTag);
        } else {
            snprintf(g_call.fromHdr, sizeof(g_call.fromHdr), "%s", origTo);
        }
        recordCall(false, g_call.peer, "answered (5s)");
        g_tg.queueNotification(String("[CALL RX] ") + g_call.peer + " (answered 5s)");
        char cd[64];
        snprintf(cd, sizeof(cd), "CALL RX INVITE %s -> 200 OK (5s)", g_call.peer);
        g_swu.appendDiag(cd);
    } else if (strncmp(msg, "BYE ", 4) == 0 || strncmp(msg, "CANCEL ", 7) == 0) {
        static char okBuf[768];
        String innerStr = g_swu.innerIp().toString();
        size_t okLen = ImsSipClient::buildSimpleResponse(msg, 200, "OK", innerStr.c_str(), false, nullptr, okBuf, sizeof(okBuf));
        if (okLen > 0) g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060, reinterpret_cast<const uint8_t *>(okBuf), okLen);
        g_swu.appendDiag(strncmp(msg, "BYE ", 4) == 0 ? "CALL RX BYE -> 200 OK" : "CALL RX CANCEL -> 200 OK");
        g_call = ActiveCall{};
    } else if (strncmp(msg, "MESSAGE ", 8) == 0) {
        static char okBuf[768];
        size_t okLen = ImsSipClient::buildMessage200Ok(msg, okBuf, sizeof(okBuf));
        if (okLen > 0) {
            g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060,
                                  reinterpret_cast<const uint8_t *>(okBuf), okLen);
        }
        DecodedSms sms;
        uint8_t rpAck[2];
        if (g_ims.handleInboundMessage(payload, payloadLen, sms, rpAck)) {
            g_swu.appendDiag("SIP RX MESSAGE (SMS) -> 200 OK");
            // Send 3GPP TS 24.341 RP-ACK addressed to inbound P-Asserted-Identity / From.
            static uint8_t ackSip[1024];
            String innerStr = g_swu.innerIp().toString();
            size_t ackLen = g_ims.buildRpAckMessage(g_id, innerStr.c_str(), msg, sms.rpMsgRef,
                                                    ackSip, sizeof(ackSip));
            if (ackLen > 0) {
                g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060, ackSip, ackLen);
                g_swu.appendDiag("SIP TX RP-ACK");
            }
        } else {
            // Log RP-ACK (0x03) / RP-ERROR (0x05) or other body hex for diagnostics.
            const uint8_t *sep = nullptr;
            for (size_t i = 0; i + 3 < payloadLen; ++i) {
                if (payload[i] == '\r' && payload[i + 1] == '\n' &&
                    payload[i + 2] == '\r' && payload[i + 3] == '\n') {
                    sep = payload + i + 4;
                    break;
                }
            }
            if (sep) {
                size_t bLen = payloadLen - static_cast<size_t>(sep - payload);
                char hx[48] = {0};
                size_t p = 0;
                for (size_t i = 0; i < bLen && i < 12 && p + 3 < sizeof(hx); ++i) {
                    p += snprintf(hx + p, sizeof(hx) - p, "%02X ", sep[i]);
                }
                char d[80];
                snprintf(d, sizeof(d), "SIP RX RP(%uB): %s", static_cast<unsigned>(bLen), hx);
                g_swu.appendDiag(d);
            } else {
                g_swu.appendDiag("SIP RX MESSAGE (unparsed)");
            }
        }
    }
}

static void printHex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        Serial.printf("%02X", data[i]);
        if (i + 1 < len) Serial.print(' ');
    }
    Serial.println();
}

static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parseHexBytes(const char *s, uint8_t *out, size_t maxLen) {
    size_t n = 0;
    while (*s && n < maxLen) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) break;
        int hi = hexVal(*s++);
        if (hi < 0 || !*s) break;
        int lo = hexVal(*s++);
        if (lo < 0) break;
        out[n++] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return n;
}

static void onSmsReceived(const DecodedSms &sms) {
    if (g_id.smsc[0] == '\0' && sms.smsc[0] != '\0') {
        snprintf(g_id.smsc, sizeof(g_id.smsc), "%s", sms.smsc);
        char d[64];
        snprintf(d, sizeof(d), "SMSC learned: %s", g_id.smsc);
        g_swu.appendDiag(d);
    }
    g_smsStore.add(false, true, sms.sender, sms.timestamp, sms.text);
    g_tg.queueNotification(String("[SMS RX] ") + sms.sender + "\n" + sms.text);
    Serial.println("\n[SMS RX] -------------------");
    Serial.printf("From: %s | Time: %s\n", sms.sender, sms.timestamp);
    Serial.printf("Text: %s\n", sms.text);
    Serial.println("----------------------------");
}

static void printHelp() {
    Serial.println("\nCommands:");
    Serial.println("  help                    - show commands");
    Serial.println("  status                  - chip, Wi-Fi, SIM, eUICC, SWu, IMS status");
    Serial.println("  sim                     - reset SIM, read ATR/ICCID/IMSI/SMSC");
    Serial.println("  profiles                - query eUICC EID and installed profiles");
    Serial.println("  enable <iccid>          - enable profile & cold-reset card");
    Serial.println("  disable <iccid>         - disable profile");
    Serial.println("  apdu <HEX>              - send raw APDU (T=0) and print resp+SW");
    Serial.println("  wifi                    - reconnect Wi-Fi (or start AP fallback)");
    Serial.println("  vowifi start            - resolve ePDG and send IKE_SA_INIT");
    Serial.println("  vowifi stop             - stop SWu tunnel");
    Serial.println("  sms list                - show received SMS inbox");
    Serial.println("  sms test                - self-test RP-DATA / TPDU GSM-7 & UCS-2");
    Serial.println("  sms send <num> <text>   - encode RP-DATA MO (and send if IMS up)");
}

static void startApFallback() {
    const char *apSsid = "ESP32-SMSoverIP";
    WiFi.mode(WIFI_AP);
    WiFi.softAP(apSsid);
    Serial.printf("[WIFI] SoftAP started: SSID=%s IP=%s\n",
                  apSsid, WiFi.softAPIP().toString().c_str());
}

static void connectWifi() {
    WiFi.mode(WIFI_STA);
    if (strlen(WIFI_SSID) > 0) {
        Serial.printf("[WIFI] Connecting to '%s' ...\n", WIFI_SSID);
        WiFi.begin(WIFI_SSID, WIFI_PASS);
    } else {
        Serial.println("[WIFI] Trying saved NVS Wi-Fi credentials ...");
        WiFi.begin();
    }

    uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED && (millis() - t0) < 12000) {
        delay(250);
        Serial.print('.');
    }
    Serial.println();
    if (WiFi.status() == WL_CONNECTED) {
        configTime(3600, 3600, "pool.ntp.org", "time.cloudflare.com", "time.google.com");
        Serial.printf("[WIFI] Connected! IP=%s (Web UI: http://%s/)\n",
                      WiFi.localIP().toString().c_str(),
                      WiFi.localIP().toString().c_str());
    } else {
        Serial.println("[WIFI] STA connection failed; starting SoftAP fallback.");
        startApFallback();
    }
}

static void printStatus() {
    Serial.printf("\n[STATUS] %s rev %d | Flash: %u MB | PSRAM: %u bytes | FreeHeap: %u\n",
                  ESP.getChipModel(), ESP.getChipRevision(),
                  ESP.getFlashChipSize() / (1024 * 1024),
                  ESP.getPsramSize(), ESP.getFreeHeap());
    if (WiFi.status() == WL_CONNECTED) {
        Serial.printf("[WIFI]   STA CONNECTED | IP=%s | RSSI=%d dBm\n",
                      WiFi.localIP().toString().c_str(), WiFi.RSSI());
    } else {
        Serial.printf("[WIFI]   AP MODE | IP=%s\n", WiFi.softAPIP().toString().c_str());
    }
    Serial.printf("[SIM]    ATR=%s | ICCID=%s | IMSI=%s | SMSC=%s\n",
                  g_id.atrValid ? "OK" : "NO",
                  g_id.iccid[0] ? g_id.iccid : "-",
                  g_id.imsi[0] ? g_id.imsi : "-",
                  g_id.smsc[0] ? g_id.smsc : "-");
    Serial.printf("[EUICC]  EID=%s | SGP.22=%s | Profiles=%u\n",
                  g_euicc.eid[0] ? g_euicc.eid : "-",
                  g_euicc.specVersion[0] ? g_euicc.specVersion : "-",
                  static_cast<unsigned>(g_euicc.profileCount));
    if (g_id.epdgFqdn[0]) {
        Serial.printf("[CARRIER] ePDG=%s | IMS=%s\n", g_id.epdgFqdn, g_id.imsDomain);
    }
    Serial.printf("[SWu]    %s", g_swu.stateName());
    if (g_swu.lastError()[0]) {
        Serial.printf(" (%s)", g_swu.lastError());
    }
    Serial.println();
    Serial.printf("[IMS]    registered=%s | stored_sms=%u (LittleFS=%s)\n",
                  g_ims.isRegistered() ? "YES" : "NO",
                  static_cast<unsigned>(g_smsStore.count()),
                  g_smsStore.isMounted() ? "OK" : "NO");
}

static void runSimProbe() {
    Serial.printf("[SIM] Probing ISO 7816-3 (RX=%d, TX=%d, CLK=%d, RST=%d, VCC=%d)...\n",
                  SIM_IO_GPIO, SIM_IO_TX_GPIO, SIM_CLK_GPIO, SIM_RST_GPIO, SIM_VCC_EN_GPIO);
    if (!g_sim.loadIdentity(g_id)) {
        Serial.printf("[SIM] ATR valid: %s (len=%u)\n",
                      g_id.atrValid ? "YES" : "NO",
                      static_cast<unsigned>(g_id.atrLen));
        if (g_id.atrLen > 0) {
            Serial.print("[SIM] ATR: ");
            printHex(g_id.atr, g_id.atrLen);
        }
        if (g_id.iccid[0]) {
            Serial.printf("[SIM] ICCID: %s\n", g_id.iccid);
        }
        Serial.println("[SIM] USIM read incomplete (no active USIM profile or AID mismatch).");
        return;
    }
    Serial.print("[SIM] ATR: ");
    printHex(g_id.atr, g_id.atrLen);
    Serial.printf("[SIM] ICCID: %s\n", g_id.iccid);
    Serial.printf("[SIM] IMSI : %s (MCC=%s MNC=%s)\n", g_id.imsi, g_id.mcc, g_id.mnc);
    Serial.printf("[SIM] SMSC : %s\n", g_id.smsc[0] ? g_id.smsc : "(not present)");
    Serial.printf("[SIM] ePDG : %s\n", g_id.epdgFqdn);
    Serial.printf("[SIM] IMS  : %s\n", g_id.imsDomain);
    Serial.printf("[SIM] NAI  : %s\n", g_id.nai);
}

static void runProfilesProbe() {
    if (!g_id.atrValid) {
        g_sim.resetAndReadAtr(g_id);
        g_sim.readIccid(g_id);
    }
    if (!g_lpa.refresh(g_euicc)) {
        Serial.printf("[EUICC] Error: %s\n", g_euicc.lastError);
        return;
    }
    Serial.printf("[EUICC] SGP.22=%s | EID=%s | Profiles=%u\n",
                  g_euicc.specVersion[0] ? g_euicc.specVersion : "-",
                  g_euicc.eid[0] ? g_euicc.eid : "-",
                  static_cast<unsigned>(g_euicc.profileCount));
    for (size_t i = 0; i < g_euicc.profileCount; ++i) {
        const EuiccProfile &p = g_euicc.profiles[i];
        Serial.printf("  [%u] %s | ICCID=%s | %s | %s | %s\n",
                      static_cast<unsigned>(i + 1),
                      p.enabled ? "ENABLED " : "DISABLED",
                      p.iccid,
                      p.provider[0] ? p.provider : "-",
                      p.nickname[0] ? p.nickname : "-",
                      p.name[0] ? p.name : "-");
    }
}

static void runSmsSelfTest() {
    const uint8_t sampleMt[] = {
        0x01, 0x05,
        0x07, 0x91, 0x93, 0x33, 0x58, 0x00, 0x00, 0xF0,
        0x00,
        0x14,
        0x04,
        0x04, 0x91, 0x21, 0x43,
        0x00, 0x00,
        0x62, 0x21, 0x22, 0x01, 0x03, 0x00, 0x40,
        0x05,
        0xC8, 0x32, 0x9B, 0xFD, 0x06
    };
    DecodedSms decoded;
    if (SmsTpdu::decodeRpDataMt(sampleMt, sizeof(sampleMt), decoded)) {
        Serial.printf("[TEST] MT decode OK -> from=%s smsc=%s time=%s text=\"%s\"\n",
                      decoded.sender, decoded.smsc, decoded.timestamp, decoded.text);
        onSmsReceived(decoded);
    } else {
        Serial.println("[TEST] MT decode FAILED");
    }

    uint8_t rpMo[240];
    size_t rpLen = 0;
    if (SmsTpdu::encodeRpDataMo(1, 1, "+393385000000", "+1234567890", "Ciao ESP32!", rpMo, sizeof(rpMo), rpLen)) {
        Serial.printf("[TEST] MO GSM-7 encode OK (%u bytes): ", static_cast<unsigned>(rpLen));
        printHex(rpMo, rpLen);
    }
    if (SmsTpdu::encodeRpDataMo(2, 2, "+393385000000", "+1234567890", "测试SMS", rpMo, sizeof(rpMo), rpLen)) {
        Serial.printf("[TEST] MO UCS-2 encode OK (%u bytes): ", static_cast<unsigned>(rpLen));
        printHex(rpMo, rpLen);
    }
}

static void handleCommand(const char *line) {
    if (strcmp(line, "help") == 0) {
        printHelp();
    } else if (strcmp(line, "status") == 0) {
        printStatus();
    } else if (strcmp(line, "sim") == 0) {
        runSimProbe();
    } else if (strcmp(line, "profiles") == 0) {
        runProfilesProbe();
    } else if (strncmp(line, "enable ", 7) == 0) {
        uint8_t rc = 0xFF;
        char err[96] = {0};
        if (g_lpa.enableProfile(line + 7, rc, err, sizeof(err))) {
            Serial.printf("[EUICC] Profile enabled (rc=%u), resetting card...\n", rc);
            runSimProbe();
        } else {
            Serial.printf("[EUICC] Enable failed: %s (rc=%u)\n", err, rc);
        }
    } else if (strncmp(line, "disable ", 8) == 0) {
        uint8_t rc = 0xFF;
        char err[96] = {0};
        if (g_lpa.disableProfile(line + 8, rc, err, sizeof(err))) {
            Serial.printf("[EUICC] Profile disabled (rc=%u)\n", rc);
        } else {
            Serial.printf("[EUICC] Disable failed: %s (rc=%u)\n", err, rc);
        }
    } else if (strncmp(line, "apdu ", 5) == 0) {
        uint8_t cmd[240];
        size_t cmdLen = parseHexBytes(line + 5, cmd, sizeof(cmd));
        if (cmdLen < 4) {
            Serial.println("[APDU] Need at least 4 hex bytes.");
            return;
        }
        uint8_t resp[512];
        size_t respLen = 0;
        uint16_t sw = 0;
        bool ok = g_sim.transceiveApdu(cmd, cmdLen, resp, sizeof(resp), respLen, sw);
        Serial.printf("[APDU] ok=%s len=%u SW=%04X\n",
                      ok ? "YES" : "NO", static_cast<unsigned>(respLen), sw);
        if (respLen > 0) {
            Serial.print("[APDU] DATA: ");
            printHex(resp, respLen);
        }
    } else if (strcmp(line, "wifi") == 0) {
        connectWifi();
    } else if (strcmp(line, "vowifi start") == 0) {
        g_swu.start(g_id);
    } else if (strcmp(line, "vowifi stop") == 0) {
        g_swu.stop();
        Serial.println("[SWu] Stopped.");
    } else if (strcmp(line, "sms list") == 0) {
        Serial.printf("[SMS] Stored count: %u\n", static_cast<unsigned>(g_smsStore.count()));
        for (size_t i = 0; i < g_smsStore.count(); ++i) {
            const SmsRecord &r = g_smsStore.at(i);
            Serial.printf("  #%lu [%s] %s %s: %s\n",
                          static_cast<unsigned long>(r.id),
                          r.outgoing ? "TX" : "RX",
                          r.timestamp, r.peer, r.text);
        }
    } else if (strcmp(line, "sms clear") == 0) {
        g_smsStore.clear();
        Serial.println("[SMS] Storage cleared.");
    } else if (strcmp(line, "sms test") == 0) {
        runSmsSelfTest();
    } else if (strncmp(line, "sms send ", 9) == 0) {
        const char *args = line + 9;
        const char *sp = strchr(args, ' ');
        if (!sp || sp == args || *(sp + 1) == '\0') {
            Serial.println("Usage: sms send <number> <text>");
            return;
        }
        char num[24] = {0};
        size_t nLen = static_cast<size_t>(sp - args);
        if (nLen >= sizeof(num)) nLen = sizeof(num) - 1;
        memcpy(num, args, nLen);
        const char *text = sp + 1;

        uint8_t rpdu[240];
        size_t rpLen = 0;
        if (!SmsTpdu::encodeRpDataMo(g_rpMsgRef++, g_tpMsgRef++,
                                     g_id.smsc, num, text,
                                     rpdu, sizeof(rpdu), rpLen)) {
            Serial.println("[SMS] Failed to encode RP-DATA MO.");
            return;
        }
        Serial.printf("[SMS] Encoded MO RP-DATA (%u bytes): ", static_cast<unsigned>(rpLen));
        printHex(rpdu, rpLen);
        if (!g_ims.isRegistered()) {
            Serial.println("[SMS] IMS not registered yet (standalone ESP/IKE_AUTH pending).");
        }
    } else if (line[0] != '\0') {
        Serial.printf("Unknown command: %s (type 'help')\n", line);
    }
}

bool appSendSms(const char *to, const char *text) {
    if (!to || !to[0] || !text || !text[0]) return false;
    uint8_t rpdu[240];
    size_t rpLen = 0;
    if (!SmsTpdu::encodeRpDataMo(g_rpMsgRef++, g_tpMsgRef++, g_id.smsc, to, text, rpdu, sizeof(rpdu), rpLen)) {
        return false;
    }
    bool sent = false;
    if (g_ims.isRegistered() && g_swu.state() == SwuState::TUNNEL_UP) {
        static uint8_t sipMsg[1024];
        String innerStr = g_swu.innerIp().toString();
        size_t sipLen = g_ims.buildSmsMessage(g_id, innerStr.c_str(), rpdu, rpLen, sipMsg, sizeof(sipMsg));
        if (sipLen > 0) {
            sent = g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060, sipMsg, sipLen);
            if (sent) g_swu.appendDiag("SIP TX MESSAGE (TG)");
        }
    }
    g_smsStore.add(true, sent, to, appNowTimestamp().c_str(), text);
    return sent;
}

String appGetStatusText() {
    return String("SWu=") + g_swu.stateName() +
           " IMS=" + (g_ims.isRegistered() ? "OK" : "NO") +
           " IP=" + g_swu.innerIp().toString() +
           " SMS=" + String(g_smsStore.count());
}

bool appTunnelControl(bool start) {
    if (!start) {
        g_swu.stop();
        g_sipRegSent = false;
        g_call = ActiveCall{};
        return true;
    }
    CarrierProfile prof = g_carriers.resolve(g_id.mcc, g_id.mnc);
    return g_swu.start(g_id, nullptr, prof.initPort, &prof);
}

String appListProfilesText() {
    g_lpa.refresh(g_euicc);
    if (g_euicc.profileCount == 0) {
        return String("No profiles found") + (g_euicc.lastError[0] ? String(": ") + g_euicc.lastError : "");
    }
    String out = "eUICC Profiles (" + String(g_euicc.profileCount) + "):\n";
    for (size_t i = 0; i < g_euicc.profileCount; ++i) {
        const EuiccProfile &p = g_euicc.profiles[i];
        const char *label = p.nickname[0] ? p.nickname : (p.name[0] ? p.name : p.provider);
        out += String(i + 1) + ". [" + (p.enabled ? "ON" : "OFF") + "] " +
               String(label[0] ? label : "-") + "\n   " + String(p.iccid) + "\n";
    }
    out += "Use: /switch <1.." + String(g_euicc.profileCount) + "> or /switch <iccid>";
    return out;
}

bool appSwitchProfile(const char *target, String &msgOut) {
    if (!target || !target[0]) { msgOut = "Usage: /switch <index|iccid>"; return false; }
    if (g_euicc.profileCount == 0) g_lpa.refresh(g_euicc);

    String iccid;
    if (strlen(target) <= 2 && target[0] >= '1' && target[0] <= '9') {
        size_t idx = static_cast<size_t>(atoi(target));
        if (idx >= 1 && idx <= g_euicc.profileCount) {
            iccid = g_euicc.profiles[idx - 1].iccid;
        }
    } else {
        iccid = target;
    }
    if (iccid.length() < 10) { msgOut = "Profile not found. Run /profiles first."; return false; }

    bool wasUp = (g_swu.state() != SwuState::IDLE);
    g_swu.stop();
    g_sipRegSent = false;
    g_call = ActiveCall{};

    uint8_t rc = 0;
    char err[96] = {0};
    if (!g_lpa.enableProfile(iccid.c_str(), rc, err, sizeof(err))) {
        msgOut = String("Switch failed (rc=") + String(rc) + "): " + String(err);
        return false;
    }
    runSimProbe();
    g_lpa.refresh(g_euicc);
    if (wasUp) {
        CarrierProfile prof = g_carriers.resolve(g_id.mcc, g_id.mnc);
        g_swu.start(g_id, nullptr, prof.initPort, &prof);
    }
    msgOut = "Switched to " + iccid + " (" + String(g_id.mcc) + "-" + String(g_id.mnc) + ")" +
             (wasUp ? "\nTunnel restarting..." : "");
    return true;
}

TelegramBot &appTelegram() { return g_tg; }

void setup() {
    Serial.begin(115200);
    delay(400);
    Serial.println();
    Serial.println("=== ESP32-SMSoverIP (eUICC LPA + Web :80) ===");
    Serial.printf("ISO 7816-3 pins -> RX=%d, TX=%d, CLK=%d, RST=%d, VCC=%d\n",
                  SIM_IO_GPIO, SIM_IO_TX_GPIO, SIM_CLK_GPIO, SIM_RST_GPIO, SIM_VCC_EN_GPIO);

    g_smsStore.begin();
    g_carriers.begin();
    g_tg.begin();
    g_tg.setCallbacks(appSendSms, appDialCall, appGetStatusText, appTunnelControl,
                      appListProfilesText, appSwitchProfile);
    g_ims.setCallback(onSmsReceived);
    g_swu.setInnerPacketCallback(onEspInnerIpPacket);
    g_sim.begin(SIM_CLK_HZ);

    // Initial boot probe of active USIM + eUICC profile list.
    runSimProbe();
    runProfilesProbe();

    // Connect to Wi-Fi (secrets.h or saved NVS) with SoftAP fallback.
    connectWifi();
    g_web.begin(80);

    printHelp();
    Serial.print("\n> ");
}

void loop() {
    g_web.handleClient();
    g_swu.poll();
    bool busyCallOrIke = (g_call.state != CallState::NONE) ||
                         (g_swu.state() != SwuState::IDLE &&
                          g_swu.state() != SwuState::TUNNEL_UP &&
                          g_swu.state() != SwuState::ERROR);
    if (!busyCallOrIke) {
        g_tg.poll();
    }
    if (g_swu.state() == SwuState::TUNNEL_UP) {
        if (!g_sipRegSent) {
            g_sipRegSent = true;
            sendInitialSipRegister();
        }
        if (g_call.state == CallState::IN_ANSWERED &&
            static_cast<int32_t>(millis() - g_call.hangupAtMs) >= 0) {
            appHangupCall();
        }
    } else {
        g_sipRegSent = false;
        g_call = ActiveCall{};
        static uint32_t lastAutoRetryMs = 0;
        if (g_swu.state() == SwuState::ERROR && g_swu.wantsAutoReconnect() &&
            WiFi.status() == WL_CONNECTED && (millis() - lastAutoRetryMs) > 6000) {
            lastAutoRetryMs = millis();
            CarrierProfile prof = g_carriers.resolve(g_id.mcc, g_id.mnc);
            g_swu.start(g_id, nullptr, prof.initPort, &prof);
        }
    }

    while (Serial.available() > 0) {
        char c = static_cast<char>(Serial.read());
        if (c == '\r') continue;
        if (c == '\n') {
            g_cmdBuf[g_cmdLen] = '\0';
            handleCommand(g_cmdBuf);
            g_cmdLen = 0;
            Serial.print("> ");
        } else if (g_cmdLen + 1 < sizeof(g_cmdBuf)) {
            g_cmdBuf[g_cmdLen++] = c;
        }
    }
    delay(5);
}
