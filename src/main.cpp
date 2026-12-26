#include <Arduino.h>
#include <WiFi.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "audio_ws.h"
#include "carrier_profiles.h"
#include "config.h"
#include "euicc_lpa.h"
#include "gm_ipsec.h"
#include "ims_sip.h"
#include "mbedtls/base64.h"
#include "sim_iso7816.h"
#include "sms_store.h"
#include "sms_tpdu.h"
#include "swu_ike.h"
#include "telegram_bot.h"
#include "ussd_session.h"
#include "voicemail.h"
#include "web_ui.h"

static SimIso7816 g_sim(SIM_IO_GPIO, SIM_CLK_GPIO, SIM_RST_GPIO,
                        SIM_VCC_EN_GPIO, SIM_VCC_ACTIVE_HIGH != 0);
static SimIdentity g_id;
static EuiccLpa g_lpa(g_sim);
static EuiccInfo g_euicc;
static SwuIkeClient g_swu(g_sim);
static GmIpsecSa g_gm;
static ImsSipClient g_ims;
static SmsStore g_smsStore;
static AudioWsServer g_audioWs;
static uint8_t g_watchdogRestarts = 0;
static uint32_t g_rebootAtMs = 0;

void appScheduleReboot(uint32_t delayMs = 600) {
    g_rebootAtMs = millis() + delayMs;
}
static CarrierProfileManager g_carriers;
static TelegramBot g_tg;
static VoicemailManager g_vm;
static WebUiServer g_web(g_sim, g_lpa, g_id, g_euicc, g_swu, g_ims, g_smsStore, g_carriers);

static uint8_t g_rpMsgRef = 1;
static uint8_t g_tpMsgRef = 1;
static char g_cmdBuf[256];
static size_t g_cmdLen = 0;
static bool g_sipRegSent = false;
static uint32_t g_registerStarted = 0;
static uint32_t g_lastRegRefreshMs = 0;
static uint32_t g_lastTunnelAttempt = 0;
static String g_epdgOverride;
static uint16_t g_portOverride = 0;
static UssdSession g_ussd;
static uint32_t g_sipNc = 1;
static uint8_t g_akaRetries = 0;
static char g_sipCnonce[16] = "a1b2c3d4";
static bool sendSipUdp(const uint8_t *payload, size_t len);
bool appSendSipPayload(const uint8_t *payload, size_t len) { return sendSipUdp(payload, len); }
bool appSetVowifi(bool enable, const char *epdg, uint16_t port);

static bool sendSipAuto(const uint8_t *payload, size_t len);
bool appSendUssd(const String &value, bool reply) {
    if (!g_ims.isRegistered() || g_swu.state() != SwuState::TUNNEL_UP) return false;
    const bool useTcp = (g_gm.active && g_gm.tcpClient && g_gm.tcpState == 2);
    if (reply) return g_ussd.reply(value, useTcp ? sendSipAuto : sendSipUdp);
    const String ip = g_swu.innerIp().toString();
    bool ok = g_ussd.start(value, g_id.imsi, g_id.imsDomain, ip.c_str(),
                           g_gm.active ? g_gm.uePortS : 5060,
                           g_ims.serviceRoute(), g_ims.securityVerify(),
                           useTcp ? sendSipAuto : sendSipUdp, useTcp);
    g_swu.appendDiag(ok ? (useTcp ? "USSD TX INVITE/TCP" : "USSD TX INVITE/UDP") : "USSD TX fail");
    return ok;
}
const char *appUssdState() { return g_ussd.state(); }
const String &appUssdText() { return g_ussd.text(); }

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
    uint32_t connectedAtMs = 0;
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

static void finishVmAndNotify() {
    g_audioWs.flush();
    if (g_vm.isActive()) {
        char vd0[180];
        snprintf(vd0, sizeof(vd0), "VM stats tx=%lu rx=%lu dec=%lu | %s",
                 static_cast<unsigned long>(g_vm.txPkts()),
                 static_cast<unsigned long>(g_vm.rxPkts()),
                 static_cast<unsigned long>(g_vm.decodedPkts()),
                 g_vm.lastDiag());
        g_swu.appendDiag(vd0);
    }
    VmRecord rec;
    if (g_vm.finishSession(&rec)) {
        g_tg.queueNotification(String("[SEGRETERIA] ") + rec.peer +
                               " (" + String(rec.durationSec) + "s)");
        char vd[64];
        snprintf(vd, sizeof(vd), "VM saved id=%lu (%us)", static_cast<unsigned long>(rec.id), rec.durationSec);
        g_swu.appendDiag(vd);
    }
}

bool appHangupCall() {
    finishVmAndNotify();
    if (g_call.state == CallState::NONE || g_swu.state() != SwuState::TUNNEL_UP) {
        g_call = ActiveCall{};
        return false;
    }
    static char byeBuf[896];
    const bool useTcp = (g_gm.active && g_gm.tcpClient && g_gm.tcpState == 2);
    String innerStr = g_swu.innerIp().toString();
    size_t n = g_ims.buildBye(g_id, innerStr.c_str(), g_call.reqUri,
                              g_call.toHdr, g_call.fromHdr, g_call.callId,
                              byeBuf, sizeof(byeBuf), useTcp);
    bool ok = false;
    if (n > 0) {
        ok = useTcp ? sendSipAuto(reinterpret_cast<const uint8_t *>(byeBuf), n)
                    : sendSipUdp(reinterpret_cast<const uint8_t *>(byeBuf), n);
        if (ok) g_swu.appendDiag(useTcp ? "CALL TX BYE/TCP" : "CALL TX BYE");
    }
    g_call = ActiveCall{};
    return ok;
}

bool appDialCall(const char *to) {
    if (!to || !to[0] || !g_ims.isRegistered() || g_swu.state() != SwuState::TUNNEL_UP) {
        char d[64];
        snprintf(d, sizeof(d), "CALL fail pre: ims=%d st=%s", g_ims.isRegistered() ? 1 : 0, g_swu.stateName());
        g_swu.appendDiag(d);
        return false;
    }
    static char invBuf[1600];
    const bool useTcp = (g_gm.active && g_gm.tcpClient && g_gm.tcpState == 2);
    String innerStr = g_swu.innerIp().toString();
    char callId[80] = {0};
    uint32_t fromTag = 0;
    uint32_t cseq = 0;
    size_t n = g_ims.buildInvite(g_id, innerStr.c_str(), to, callId, sizeof(callId),
                                 fromTag, cseq, invBuf, sizeof(invBuf), useTcp);
    if (n == 0) {
        g_swu.appendDiag("CALL fail: buildInvite=0");
        return false;
    }
    if (!(useTcp ? sendSipAuto(reinterpret_cast<const uint8_t *>(invBuf), n)
                 : sendSipUdp(reinterpret_cast<const uint8_t *>(invBuf), n))) {
        char d[48];
        snprintf(d, sizeof(d), "CALL fail: send n=%u", static_cast<unsigned>(n));
        g_swu.appendDiag(d);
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
    char d[56];
    snprintf(d, sizeof(d), "CALL TX INVITE%s n=%u", useTcp ? "/TCP" : "", static_cast<unsigned>(n));
    g_swu.appendDiag(d);
    return true;
}

bool appSendDtmf(char digit) {
    bool ok = g_vm.queueDtmf(digit);
    if (ok) {
        char d[32];
        snprintf(d, sizeof(d), "DTMF TX: %c", digit);
        g_swu.appendDiag(d);
    }
    return ok;
}

String appGetCallsJson() {
    const char *st = (g_call.state == CallState::IN_ANSWERED) ? "IN_ANSWERED"
                   : (g_call.state == CallState::OUT_CALLING) ? "OUT_CALLING" : "IDLE";
    const bool connected = (g_call.state != CallState::NONE && g_call.connectedAtMs != 0);
    const uint32_t elapsedSec = connected ? ((millis() - g_call.connectedAtMs) / 1000UL) : 0UL;
    String out = "{\"state\":\"" + String(st) + "\",\"peer\":\"" + String(g_call.peer) +
                 "\",\"connected\":" + String(connected ? "true" : "false") +
                 ",\"elapsedSec\":" + String(elapsedSec) + ",\"calls\":[";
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
    // TIM Italy requires sec-agree on REGISTER (avoids initial 421 Extension Required round-trip).
    const bool isTim = (strcmp(g_id.mcc, "222") == 0 && (strcmp(g_id.mnc, "01") == 0 || strcmp(g_id.mnc, "001") == 0));
    if (isTim && !g_ims.useSecAgree()) {
        g_gm.reset();
        g_gm.ueSpiC = 100000UL + (esp_random() % 899990UL);
        g_gm.ueSpiS = g_gm.ueSpiC + 1;
        g_ims.setGmClientParams(g_gm.ueSpiC, g_gm.ueSpiS, g_gm.uePortC, g_gm.uePortS);
        g_ims.setUseSecAgree(true);
    }
    static char sipBuf[1400];
    String innerStr = g_swu.innerIp().toString();
    size_t n = g_ims.buildRegister(g_id, innerStr.c_str(), nullptr, nullptr, nullptr, nullptr, 0,
                                   sipBuf, sizeof(sipBuf));
    if (n > 0) {
        sendSipUdp(reinterpret_cast<const uint8_t *>(sipBuf), n);
        g_swu.appendDiag(g_ims.useSecAgree() ? "SIP TX REGISTER (sec-agree)" : "SIP TX REGISTER");
    }
}

static uint16_t gmCsum(const uint8_t *src4, const uint8_t *dst4, uint8_t proto, const uint8_t *l4, size_t l4Len) {
    uint32_t sum = 0;
    for (int i = 0; i < 4; i += 2) {
        sum += static_cast<uint32_t>((src4[i] << 8) | src4[i + 1]);
        sum += static_cast<uint32_t>((dst4[i] << 8) | dst4[i + 1]);
    }
    sum += proto;
    sum += static_cast<uint32_t>(l4Len);
    for (size_t i = 0; i + 1 < l4Len; i += 2) sum += static_cast<uint32_t>((l4[i] << 8) | l4[i + 1]);
    if (l4Len & 1) sum += static_cast<uint32_t>(l4[l4Len - 1] << 8);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

// Send one TCP segment to the P-CSCF over the Gm ESP SA (response direction: SPI = P-CSCF spi-c).
static bool gmTcpSend(uint8_t flags, const uint8_t *data, size_t dataLen, bool mss) {
    static uint8_t seg[1300];
    const size_t hdr = mss ? 24 : 20;
    if (hdr + dataLen > sizeof(seg)) return false;
    memset(seg, 0, hdr);
    const uint16_t srcPort = g_gm.tcpClient ? g_gm.uePortC : g_gm.uePortS;
    const uint16_t dstPort = g_gm.tcpClient ? g_gm.pcscfPortS : g_gm.tcpPeerPort;
    const uint32_t dstSpi = g_gm.tcpClient ? g_gm.pcscfSpiS : g_gm.pcscfSpiC;
    seg[0] = srcPort >> 8; seg[1] = srcPort & 0xFF;
    seg[2] = dstPort >> 8; seg[3] = dstPort & 0xFF;
    for (int i = 0; i < 4; ++i) {
        seg[4 + i] = static_cast<uint8_t>(g_gm.tcpSeq >> (24 - 8 * i));
        seg[8 + i] = static_cast<uint8_t>(g_gm.tcpAck >> (24 - 8 * i));
    }
    seg[12] = static_cast<uint8_t>((hdr / 4) << 4);
    seg[13] = flags;
    seg[14] = 0x20; seg[15] = 0x00; // window 8192
    if (mss) { seg[20] = 2; seg[21] = 4; seg[22] = 0x03; seg[23] = 0xE8; } // MSS 1000
    if (dataLen) memcpy(seg + hdr, data, dataLen);
    IPAddress s = g_swu.innerIp(), d = g_swu.pcscfIp();
    uint8_t s4[4] = {s[0], s[1], s[2], s[3]}, d4[4] = {d[0], d[1], d[2], d[3]};
    uint16_t cs = gmCsum(s4, d4, 6, seg, hdr + dataLen);
    seg[16] = cs >> 8; seg[17] = cs & 0xFF;
    static uint8_t ipBuf[1500];
    size_t n = g_gm.wrapL4(s, d, 6, dstSpi, seg, hdr + dataLen, ipBuf, sizeof(ipBuf));
    if (n == 0) return false;
    return g_swu.sendEspInnerPacket(ipBuf, n);
}

static bool gmTcpSendData(const uint8_t *payload, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = (len - off > 1000) ? 1000 : (len - off);
        if (!gmTcpSend(0x18, payload + off, chunk, false)) return false;
        g_gm.tcpSeq += static_cast<uint32_t>(chunk);
        off += chunk;
    }
    return true;
}

// A TCP segment can contain several SIP messages or only part of one.
static char g_sipTcpBuffer[4096];
static size_t g_sipTcpLength = 0;
static uint8_t g_pendingTcpSip[2048];
static size_t g_pendingTcpSipLen = 0;

static void resetSipTcp() {
    g_sipTcpLength = 0;
    g_gm.tcpState = 0;
    g_gm.tcpClient = 0;
    g_pendingTcpSipLen = 0;
}

static bool gmTcpOpenAndSend(const uint8_t *payload, size_t len) {
    if (!g_gm.active || !payload || len == 0 || len > sizeof(g_pendingTcpSip)) return false;
    if (g_gm.tcpClient && g_gm.tcpState == 2) {
        return gmTcpSendData(payload, len);
    }
    g_sipTcpLength = 0;
    g_gm.tcpClient = 1;
    g_gm.tcpPeerPort = g_gm.pcscfPortS;
    g_gm.tcpSeq = esp_random();
    g_gm.tcpAck = 0;
    memcpy(g_pendingTcpSip, payload, len);
    g_pendingTcpSipLen = len;
    if (!gmTcpSend(0x02, nullptr, 0, true)) {
        resetSipTcp();
        return false;
    }
    ++g_gm.tcpSeq;
    g_gm.tcpState = 3; // SYN_SENT
    g_swu.appendDiag("GM TCP SYN -> P-CSCF");
    return true;
}

static bool gmTcpInput(const uint8_t *s, size_t n) {
    if (n < 20) return false;
    const uint16_t sport = (static_cast<uint16_t>(s[0]) << 8) | s[1];
    const uint16_t dport = (static_cast<uint16_t>(s[2]) << 8) | s[3];
    const uint32_t seq = (static_cast<uint32_t>(s[4]) << 24) | (static_cast<uint32_t>(s[5]) << 16) |
                         (static_cast<uint32_t>(s[6]) << 8) | s[7];
    size_t off = static_cast<size_t>(s[12] >> 4) * 4;
    const uint8_t flags = s[13];
    const bool portOk = (dport == g_gm.uePortS) || (g_gm.tcpClient && dport == g_gm.uePortC);
    if (off < 20 || off > n || !portOk) return false;

    if (g_gm.tcpClient && g_gm.tcpState == 3 && (flags & 0x12) == 0x12) {
        g_gm.tcpAck = seq + 1;
        g_gm.tcpState = 2;
        gmTcpSend(0x10, nullptr, 0, false);
        g_swu.appendDiag("GM TCP ESTAB");
        if (g_pendingTcpSipLen > 0) {
            bool ok = gmTcpSendData(g_pendingTcpSip, g_pendingTcpSipLen);
            char td[64];
            snprintf(td, sizeof(td), "GM TCP TX(%uB) ok=%d", static_cast<unsigned>(g_pendingTcpSipLen), ok ? 1 : 0);
            g_swu.appendDiag(td);
            g_pendingTcpSipLen = 0;
        }
        return false;
    }

    if ((flags & 0x02) && !(flags & 0x10)) {
        resetSipTcp();
        g_gm.tcpClient = 0;
        g_gm.tcpPeerPort = sport;
        g_gm.tcpAck = seq + 1;
        g_gm.tcpSeq = esp_random();
        if (gmTcpSend(0x12, nullptr, 0, true)) {
            ++g_gm.tcpSeq;
            g_gm.tcpState = 1;
        }
        return false;
    }
    if (!g_gm.tcpState || sport != g_gm.tcpPeerPort) return false;
    if (flags & 0x04) {
        g_swu.appendDiag("GM TCP RST");
        resetSipTcp();
        return false;
    }
    if (g_gm.tcpState == 1 && (flags & 0x10)) g_gm.tcpState = 2;
    if (g_gm.tcpState != 2) return false;

    const size_t dataLen = n - off;
    const int32_t delta = static_cast<int32_t>(seq - g_gm.tcpAck);
    if (delta > 0) {
        gmTcpSend(0x10, nullptr, 0, false);
        return false;
    }
    const size_t overlap = static_cast<uint32_t>(g_gm.tcpAck - seq);
    if (overlap > dataLen) {
        if (dataLen || (flags & 0x01)) gmTcpSend(0x10, nullptr, 0, false);
        return false;
    }
    const size_t fresh = dataLen - overlap;
    if (fresh >= sizeof(g_sipTcpBuffer) - g_sipTcpLength) {
        g_swu.appendDiag("SIP TCP: receive buffer full, resetting connection");
        gmTcpSend(0x14, nullptr, 0, false);
        resetSipTcp();
        return false;
    }
    if (fresh) {
        memcpy(g_sipTcpBuffer + g_sipTcpLength, s + off + overlap, fresh);
        g_sipTcpLength += fresh;
        g_gm.tcpAck += static_cast<uint32_t>(fresh);
    }
    const bool fin = (flags & 0x01) != 0;
    if (fin) ++g_gm.tcpAck;
    if (dataLen || fin) gmTcpSend(0x10, nullptr, 0, false);
    return fin;
}

static size_t gmTcpNextMessage(char *out, size_t outMax) {
    // RFC 5626 CRLF keepalives must not become part of the SIP start line.
    while (g_sipTcpLength >= 2 && memcmp(g_sipTcpBuffer, "\r\n", 2) == 0) {
        g_sipTcpLength -= 2;
        memmove(g_sipTcpBuffer, g_sipTcpBuffer + 2, g_sipTcpLength);
    }
    g_sipTcpBuffer[g_sipTcpLength] = '\0';
    const char *headerEnd = strstr(g_sipTcpBuffer, "\r\n\r\n");
    if (!headerEnd) return 0;
    const size_t headerLength = static_cast<size_t>(headerEnd - g_sipTcpBuffer) + 4;
    char field[16];
    if (!ImsSipClient::extractHeaderValue(g_sipTcpBuffer, "Content-Length", field, sizeof(field))) {
        g_swu.appendDiag("SIP TCP: missing Content-Length");
        gmTcpSend(0x14, nullptr, 0, false);
        resetSipTcp();
        return 0;
    }
    char *end = nullptr;
    const unsigned long bodyLength = strtoul(field, &end, 10);
    if (end == field || *end != '\0' || headerLength >= outMax || bodyLength >= outMax - headerLength) {
        g_swu.appendDiag("SIP TCP: invalid message length");
        gmTcpSend(0x14, nullptr, 0, false);
        resetSipTcp();
        return 0;
    }
    const size_t frameLength = headerLength + bodyLength;
    if (g_sipTcpLength < frameLength) return 0;
    memcpy(out, g_sipTcpBuffer, frameLength);
    out[frameLength] = '\0';
    g_sipTcpLength -= frameLength;
    memmove(g_sipTcpBuffer, g_sipTcpBuffer + frameLength, g_sipTcpLength);
    return frameLength;
}

static bool sendSipUdp(const uint8_t *payload, size_t len) {
    if (g_gm.rxViaTcp && g_gm.tcpState == 2) {
        return gmTcpSendData(payload, len);
    }
    if (g_gm.active) {
        static uint8_t ipBuf[1480];
        size_t ipLen = g_gm.wrapUdp(g_swu.innerIp(), g_swu.pcscfIp(),
                                    g_gm.uePortC, g_gm.pcscfPortS, g_gm.pcscfSpiS,
                                    payload, len, ipBuf, sizeof(ipBuf));
        if (ipLen == 0) {
            char d[48];
            snprintf(d, sizeof(d), "GM wrap fail len=%u", static_cast<unsigned>(len));
            g_swu.appendDiag(d);
            return false;
        }
        bool ok = g_swu.sendEspInnerPacket(ipBuf, ipLen);
        if (!ok) {
            char d[48];
            snprintf(d, sizeof(d), "GM send fail ipLen=%u", static_cast<unsigned>(ipLen));
            g_swu.appendDiag(d);
        }
        return ok;
    }
    return g_swu.sendEspInnerUdp(g_swu.pcscfIp(), 5060, 5060, payload, len);
}

static bool sendSipAuto(const uint8_t *payload, size_t len) {
    if (g_gm.active && g_gm.tcpClient && g_gm.tcpState == 2) {
        return gmTcpSendData(payload, len);
    }
    return sendSipUdp(payload, len);
}

static void handleSipPacket(const char *msg, size_t copyLen);

static void onEspInnerIpPacket(const uint8_t *ip, size_t len) {
    if (!ip || len < 20) return;
    if ((ip[0] >> 4) != 4) {
        char d[48];
        snprintf(d, sizeof(d), "IP drop v=%u len=%u", ip[0] >> 4, static_cast<unsigned>(len));
        g_swu.appendDiag(d);
        return;
    }

    // Reassemble fragmented inner IPv4 packets (e.g. >1400B Gm ESP 200 OK / 183 / INVITE).
    static uint8_t s_reass[2400];
    static uint16_t s_reassId = 0;
    static uint8_t s_reassProto = 0;
    static uint8_t s_reassSrc[4] = {0};
    static size_t s_reassTotal = 0;
    static size_t s_reassGot = 0;
    static uint32_t s_reassMs = 0;
    static bool s_reassHead = false;
    static bool s_reassTail = false;

    const size_t outerIhl = static_cast<size_t>(ip[0] & 0x0F) * 4;
    if (outerIhl < 20 || outerIhl > len) return;
    const uint16_t fragField = static_cast<uint16_t>((ip[6] << 8) | ip[7]);
    const bool mf = (fragField & 0x2000) != 0;
    const size_t fragOff = static_cast<size_t>(fragField & 0x1FFF) * 8;
    if (mf || fragOff != 0) {
        const uint16_t ipId = static_cast<uint16_t>((ip[4] << 8) | ip[5]);
        const size_t payLen = len - outerIhl;
        const uint32_t now = millis();
        if (s_reassMs == 0 || (now - s_reassMs) > 3000UL ||
            ipId != s_reassId || ip[9] != s_reassProto || memcmp(ip + 12, s_reassSrc, 4) != 0) {
            s_reassId = ipId;
            s_reassProto = ip[9];
            memcpy(s_reassSrc, ip + 12, 4);
            s_reassTotal = 0;
            s_reassGot = 0;
            s_reassHead = false;
            s_reassTail = false;
            s_reassMs = now;
        }
        if (outerIhl + fragOff + payLen > sizeof(s_reass)) {
            s_reassMs = 0;
            return;
        }
        if (fragOff == 0) {
            memcpy(s_reass, ip, outerIhl);
            s_reassHead = true;
        }
        memcpy(s_reass + 20 + fragOff, ip + outerIhl, payLen);
        s_reassGot += payLen;
        if (!mf) {
            s_reassTotal = 20 + fragOff + payLen;
            s_reassTail = true;
        }
        if (!s_reassHead || !s_reassTail || s_reassGot < (s_reassTotal - 20)) {
            char fd[64];
            snprintf(fd, sizeof(fd), "IP FRAG id=%04X off=%u mf=%d len=%u", ipId,
                     static_cast<unsigned>(fragOff), mf ? 1 : 0, static_cast<unsigned>(payLen));
            g_swu.appendDiag(fd);
            return;
        }
        {
            char fd[64];
            snprintf(fd, sizeof(fd), "IP REASS OK id=%04X tot=%u", ipId, static_cast<unsigned>(s_reassTotal));
            g_swu.appendDiag(fd);
        }
        s_reass[0] = 0x45;
        s_reass[2] = static_cast<uint8_t>((s_reassTotal >> 8) & 0xFF);
        s_reass[3] = static_cast<uint8_t>(s_reassTotal & 0xFF);
        s_reass[6] = 0; s_reass[7] = 0;
        ip = s_reass;
        len = s_reassTotal;
        s_reassMs = 0;
    }

    if (len < 28) return;

    static char msg[4096];
    size_t copyLen = 0;
    struct TcpGuard { ~TcpGuard() { g_gm.rxViaTcp = false; } } tcpGuard;

    if (ip[9] == 50) {
        // Inner 3GPP Gm IPsec ESP packet (transport mode)
        if (!g_gm.active) {
            g_swu.appendDiag("GM drop inactive");
            return;
        }
        uint16_t frag = static_cast<uint16_t>((ip[6] << 8) | ip[7]);
        static uint8_t l4[1900];
        uint8_t proto = 0;
        size_t l4Len = 0;
        if (!g_gm.unwrapL4(ip, len, proto, l4, sizeof(l4), l4Len)) {
            char d[72];
            snprintf(d, sizeof(d), "GM fail r=%u len=%u f=%04X spi=%lu", g_gm.lastFail,
                     static_cast<unsigned>(len), frag, static_cast<unsigned long>(g_gm.lastSpi));
            g_swu.appendDiag(d);
            return;
        }
        size_t pLen = 0;
        if (proto == 6) {
            const bool fin = gmTcpInput(l4, l4Len);
            while (g_gm.tcpState == 2 && (pLen = gmTcpNextMessage(msg, sizeof(msg))) != 0) {
                g_gm.rxViaTcp = true;
                char td[56];
                snprintf(td, sizeof(td), "GM RX/TCP(%uB): %.18s", static_cast<unsigned>(pLen), msg);
                g_swu.appendDiag(td);
                handleSipPacket(msg, pLen);
            }
            if (fin && g_gm.tcpState == 2) {
                gmTcpSend(0x11, nullptr, 0, false);
                ++g_gm.tcpSeq;
                resetSipTcp();
            }
            return;
        } else if (proto == 17 && l4Len >= 8) {
            uint16_t uLen = static_cast<uint16_t>((l4[4] << 8) | l4[5]);
            if (uLen < 8 || uLen > l4Len) return;
            pLen = uLen - 8;
            if (pLen > sizeof(msg) - 1) return;
            memcpy(msg, l4 + 8, pLen);
        } else {
            return;
        }
        if (pLen < 12) return;
        copyLen = pLen;
        msg[copyLen] = '\0';
        char d[48];
        snprintf(d, sizeof(d), "GM RX%s(%uB): %.16s", g_gm.rxViaTcp ? "/TCP" : "",
                 static_cast<unsigned>(pLen), msg);
        g_swu.appendDiag(d);
    } else if (ip[9] == 17) {
        size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
        if (ihl < 20 || ihl + 8 > len) return;
        const uint8_t *udp = ip + ihl;
        uint16_t srcPort = static_cast<uint16_t>((udp[0] << 8) | udp[1]);
        uint16_t dstPort = static_cast<uint16_t>((udp[2] << 8) | udp[3]);
        uint16_t udpLen = static_cast<uint16_t>((udp[4] << 8) | udp[5]);
        if (udpLen < 8 || ihl + udpLen > len) return;
        const uint8_t *payload = udp + 8;
        size_t payloadLen = udpLen - 8;
        if (dstPort == VoicemailManager::kRtpLocalPort) {
            if (g_vm.isActive()) {
                IPAddress srcIp(ip[12], ip[13], ip[14], ip[15]);
                g_vm.onRtpPacket(payload, payloadLen, &srcIp, srcPort);
            }
            return;
        }
        if (dstPort != 5060 && dstPort != g_gm.uePortC && dstPort != g_gm.uePortS) {
            char ud[64];
            snprintf(ud, sizeof(ud), "UDP drop %u->%u len=%u", srcPort, dstPort, static_cast<unsigned>(payloadLen));
            g_swu.appendDiag(ud);
            return;
        }
        if (payloadLen < 12) return;
        copyLen = (payloadLen < sizeof(msg) - 1) ? payloadLen : (sizeof(msg) - 1);
        memcpy(msg, payload, copyLen);
        msg[copyLen] = '\0';
    } else {
        char pd[56];
        snprintf(pd, sizeof(pd), "IP drop proto=%u len=%u", ip[9], static_cast<unsigned>(len));
        g_swu.appendDiag(pd);
        return;
    }

    handleSipPacket(msg, copyLen);
}

static void handleSipPacket(const char *msg, size_t copyLen) {
    const bool isResponse = strncmp(msg, "SIP/2.0 ", 8) == 0;
    if (!isResponse && g_ussd.handle(msg, sendSipAuto)) return;
    if (isResponse) {
        char statusLine[48] = {0};
        const char *eol = strchr(msg, '\r');
        size_t sl = eol ? static_cast<size_t>(eol - msg) : 24;
        if (sl >= sizeof(statusLine)) sl = sizeof(statusLine) - 1;
        memcpy(statusLine, msg, sl);
        char cseqHdr[64] = {0};
        ImsSipClient::extractHeaderValue(msg, "CSeq", cseqHdr, sizeof(cseqHdr));
        char *method = cseqHdr + strcspn(cseqHdr, " \t");
        method += strspn(method, " \t");
        method[strcspn(method, " \t")] = '\0';
        char d[80];
        snprintf(d, sizeof(d), "SIP RX %s [%.*s]", statusLine + 8, 12, *method ? method : "?");
        g_swu.appendDiag(d);
        if (g_ussd.handle(msg, sendSipAuto)) return;
        if (strncmp(msg + 8, "494", 3) == 0 && strcmp(method, "MESSAGE") == 0) {
            snprintf(d, sizeof(d), "SMS security: GM=%s Verify=%s Via=%u",
                     g_gm.active ? "on" : "off", g_ims.securityVerify()[0] ? "set" : "missing",
                     g_ims.securityVerify()[0] ? unsigned(g_gm.uePortS) : 5060U);
            g_swu.appendDiag(d);
        }
        if (atoi(msg + 8) >= 400 && strncmp(msg + 8, "401", 3) != 0) {
            char warnHdr[128] = {0};
            if (ImsSipClient::extractHeaderValue(msg, "Warning", warnHdr, sizeof(warnHdr)) ||
                ImsSipClient::extractHeaderValue(msg, "Reason", warnHdr, sizeof(warnHdr)) ||
                ImsSipClient::extractHeaderValue(msg, "Error-Info", warnHdr, sizeof(warnHdr))) {
                char wd[144];
                snprintf(wd, sizeof(wd), "SIP WHY: %s", warnHdr);
                g_swu.appendDiag(wd);
            } else {
                // Dump compact header list so we can diagnose silent 400/403/421 remotely.
                char hdrs[160] = {0};
                size_t hp = 0;
                const char *p = strchr(msg, '\n');
                while (p && hp + 2 < sizeof(hdrs)) {
                    p++;
                    if (*p == '\r' || *p == '\n' || *p == '\0') break;
                    const char *nl = strchr(p, '\r');
                    if (!nl) nl = strchr(p, '\n');
                    size_t ll = nl ? static_cast<size_t>(nl - p) : strlen(p);
                    if (strncasecmp(p, "Via:", 4) != 0 &&
                        strncasecmp(p, "From:", 5) != 0 &&
                        strncasecmp(p, "To:", 3) != 0 &&
                        strncasecmp(p, "Call-ID:", 8) != 0 &&
                        strncasecmp(p, "CSeq:", 5) != 0 &&
                        strncasecmp(p, "Content-Length:", 15) != 0 &&
                        strncasecmp(p, "v:", 2) != 0 &&
                        strncasecmp(p, "f:", 2) != 0 &&
                        strncasecmp(p, "t:", 2) != 0 &&
                        strncasecmp(p, "i:", 2) != 0 &&
                        strncasecmp(p, "l:", 2) != 0) {
                        if (hp > 0 && hp + 1 < sizeof(hdrs)) hdrs[hp++] = ';';
                        size_t take = (ll < sizeof(hdrs) - hp - 1) ? ll : (sizeof(hdrs) - hp - 1);
                        memcpy(hdrs + hp, p, take);
                        hp += take;
                        hdrs[hp] = '\0';
                    }
                    p = nl ? strchr(nl, '\n') : nullptr;
                }
                const char *body = strstr(msg, "\r\n\r\n");
                if (body && body[4] != '\0') {
                    char bd[120];
                    snprintf(bd, sizeof(bd), "SIP BODY: %.80s", body + 4);
                    g_swu.appendDiag(bd);
                }
                if (hdrs[0] != '\0') {
                    char wd[180];
                    snprintf(wd, sizeof(wd), "SIP HDR: %s", hdrs);
                    g_swu.appendDiag(wd);
                }
            }
        }

        // Handle outbound INVITE responses (auto-ACK + immediate BYE on 200 OK).
        char cidHdr[80] = {0};
        ImsSipClient::extractHeaderValue(msg, "Call-ID", cidHdr, sizeof(cidHdr));
        if (g_call.state == CallState::OUT_CALLING &&
            strstr(cseqHdr, "INVITE") != nullptr &&
            strcmp(cidHdr, g_call.callId) == 0) {
            int code = atoi(msg + 8);
            if (code == 183) {
                char rq[48] = {0}, rs[24] = {0}, se[32] = {0};
                ImsSipClient::extractHeaderValue(msg, "Require", rq, sizeof(rq));
                ImsSipClient::extractHeaderValue(msg, "RSeq", rs, sizeof(rs));
                ImsSipClient::extractHeaderValue(msg, "Session-Expires", se, sizeof(se));
                if (rq[0] || rs[0] || se[0]) {
                    char hd[128];
                    snprintf(hd, sizeof(hd), "183 HDR: req=%s rseq=%s se=%s", rq, rs, se);
                    g_swu.appendDiag(hd);
                }
            }
            if (code == 183 && g_vm.isEnabled() && !g_vm.isActive()) {
                IPAddress rtpIp;
                uint16_t rtpPort = 0;
                uint8_t chosenPt = 8;
                char codecsSum[96] = {0};
                bool isAmr = false, amrOa = true;
                if (VoicemailManager::parseRemoteSdp(msg, rtpIp, rtpPort, chosenPt, codecsSum, sizeof(codecsSum), &isAmr, &amrOa)) {
                    if (g_call.connectedAtMs == 0) g_call.connectedAtMs = millis();
                    char cdiag[120];
                    snprintf(cdiag, sizeof(cdiag), "OUT 183 SDP: %s (pt=%u%s)", codecsSum, chosenPt, isAmr ? " AMR" : "");
                    g_swu.appendDiag(cdiag);
                    g_vm.startSession(g_call.peer, appNowTimestamp().c_str(), rtpIp, rtpPort, chosenPt, isAmr, amrOa);
                    g_swu.appendDiag("CALL 183 -> VM recording");
                }
                return;
            }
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
                const bool useTcpAck = (g_gm.active && g_gm.tcpClient && g_gm.tcpState == 2);
                String innerStr = g_swu.innerIp().toString();
                size_t aLen = g_ims.buildAck(g_id, innerStr.c_str(), g_call.reqUri,
                                             g_call.toHdr, g_call.fromTag, g_call.callId,
                                             g_call.inviteCseq, ackBuf, sizeof(ackBuf), useTcpAck);
                if (aLen > 0) {
                    if (useTcpAck) sendSipAuto(reinterpret_cast<const uint8_t *>(ackBuf), aLen);
                    else sendSipUdp(reinterpret_cast<const uint8_t *>(ackBuf), aLen);
                }
                if (code == 200) {
                    IPAddress rtpIp;
                    uint16_t rtpPort = 0;
                    uint8_t chosenPt = 8;
                    char codecsSum[96] = {0};
                    bool isAmr = false, amrOa = true;
                    bool hasSdp = VoicemailManager::parseRemoteSdp(msg, rtpIp, rtpPort, chosenPt, codecsSum, sizeof(codecsSum), &isAmr, &amrOa);
                    if (codecsSum[0]) {
                        char cdiag[120];
                        snprintf(cdiag, sizeof(cdiag), "OUT SDP: %s (pt=%u%s)", codecsSum, chosenPt, isAmr ? " AMR" : "");
                        g_swu.appendDiag(cdiag);
                    }
                    if (g_vm.isEnabled() && (hasSdp || g_vm.isActive())) {
                        g_call.state = CallState::IN_ANSWERED;
                        if (g_call.connectedAtMs == 0) g_call.connectedAtMs = millis();
                        g_call.hangupAtMs = 0UL; // Handled by voicemail greeting/max-duration/BYE
                        if (!g_vm.isActive()) {
                            g_vm.startSession(g_call.peer, appNowTimestamp().c_str(), rtpIp, rtpPort, chosenPt, isAmr, amrOa);
                        }
                        recordCall(true, g_call.peer, "voicemail");
                        g_swu.appendDiag("CALL 200 OK -> VM greeting");
                    } else if (g_vm.config().autoHangupSec == 0) {
                        g_call.state = CallState::IN_ANSWERED;
                        if (g_call.connectedAtMs == 0) g_call.connectedAtMs = millis();
                        g_call.hangupAtMs = 0UL;
                        recordCall(true, g_call.peer, "answered (manual)");
                        g_swu.appendDiag("CALL 200 OK -> manual");
                    } else {
                        uint16_t ah = g_vm.config().autoHangupSec;
                        g_call.state = CallState::IN_ANSWERED;
                        if (g_call.connectedAtMs == 0) g_call.connectedAtMs = millis();
                        g_call.hangupAtMs = millis() + static_cast<uint32_t>(ah) * 1000UL;
                        char st[32];
                        snprintf(st, sizeof(st), "answered (%us)", ah);
                        recordCall(true, g_call.peer, st);
                        g_swu.appendDiag("CALL 200 OK -> timed BYE");
                    }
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

        if (strcmp(method, "REGISTER") != 0) return;
        if (strncmp(msg + 8, "200", 3) == 0) {
            g_akaRetries = 0;
            char hdrTmp[256] = {0};
            if (ImsSipClient::extractHeaderValue(msg, "Contact", hdrTmp, sizeof(hdrTmp))) {
                const char *ex = strcasestr(hdrTmp, "expires=");
                char cd[220];
                snprintf(cd, sizeof(cd), "REG200 contact-exp=%.190s", ex ? ex : "none");
                g_swu.appendDiag(cd);
            }
            if (ImsSipClient::extractHeaderValue(msg, "P-Associated-URI", hdrTmp, sizeof(hdrTmp))) {
                g_swu.appendDiag("REG200 PAU=Y");
            } else {
                g_swu.appendDiag("REG200 PAU=N");
            }
            if (ImsSipClient::extractHeaderValue(msg, "Path", hdrTmp, sizeof(hdrTmp))) {
                char pd[160];
                snprintf(pd, sizeof(pd), "REG200 Path=%.140s", hdrTmp);
                g_swu.appendDiag(pd);
            }
            if (g_ims.serviceRoute()[0]) {
                char srd[180];
                snprintf(srd, sizeof(srd), "SR=%s", g_ims.serviceRoute());
                g_swu.appendDiag(srd);
            }
        }
        if (strncmp(msg + 8, "421", 3) == 0 && !g_ims.useSecAgree()) {
            char reqHdr[96] = {0};
            if (ImsSipClient::extractHeaderValue(msg, "Require", reqHdr, sizeof(reqHdr)) &&
                strcasestr(reqHdr, "sec-agree") != nullptr) {
                g_gm.reset();
                g_gm.ueSpiC = 100000UL + (esp_random() % 899990UL);
                g_gm.ueSpiS = g_gm.ueSpiC + 1;
                g_ims.setGmClientParams(g_gm.ueSpiC, g_gm.ueSpiS, g_gm.uePortC, g_gm.uePortS);
                g_ims.setUseSecAgree(true);
                g_swu.appendDiag("Auto-enabling sec-agree -> retry REGISTER");
                sendInitialSipRegister();
                return;
            }
        }
        SipAuthChallenge ch;
        g_ims.handleSipResponse(msg, ch);
        if (strncmp(msg + 8, "401", 3) == 0 && !ch.valid) {
            char wa[200] = {0};
            if (!ImsSipClient::extractHeaderValue(msg, "WWW-Authenticate", wa, sizeof(wa))) {
                ImsSipClient::extractHeaderValue(msg, "Proxy-Authenticate", wa, sizeof(wa));
            }
            char d[240];
            snprintf(d, sizeof(d), "SIP 401 no-nonce len=%u wa=%.160s", static_cast<unsigned>(copyLen), wa);
            g_swu.appendDiag(d);
        }
        if (ch.valid && ch.nonce[0] != '\0') {
            if (g_akaRetries >= 3) {
                g_swu.appendDiag("SIP AKA retry limit reached (3)");
                return;
            }
            g_akaRetries++;
            char secSrv[384] = {0};
            const bool hasSecurityOffer = ImsSipClient::readSecurityOffer(msg, secSrv, sizeof(secSrv));
            char info[220];
            snprintf(info, sizeof(info), "401 alg=%s qop=%s opq=%s rlm=%s ss=%.64s",
                     ch.algorithm, ch.qop, ch.opaque[0] ? "Y" : "N", ch.realm, secSrv);
            g_swu.appendDiag(info);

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
                    if (auth.ok && hasSecurityOffer && g_gm.parseSecurityServer(secSrv)) {
                        if (g_gm.tcpClient) {
                            resetSipTcp();
                        }
                        g_gm.setKeys(auth.ck, auth.ik);
                        g_ims.acceptSecurityOffer(secSrv);
                        char gmInfo[128];
                        snprintf(gmInfo, sizeof(gmInfo), "GM SA spiC=%lu spiS=%lu pC=%u pS=%u ssLen=%u %s",
                                 static_cast<unsigned long>(g_gm.pcscfSpiC),
                                 static_cast<unsigned long>(g_gm.pcscfSpiS),
                                 g_gm.pcscfPortC, g_gm.pcscfPortS,
                                 static_cast<unsigned>(strlen(secSrv)),
                                 g_gm.useAesCbc ? "aes-cbc" : "null");
                        g_swu.appendDiag(gmInfo);
                    }
                    if (ImsSipClient::computeDigestResponse(ch, username, "REGISTER", uri,
                                                            auth.res, auth.resLen,
                                                            nullptr, 0,
                                                            g_sipCnonce, g_sipNc, isAuts,
                                                            respHex, sizeof(respHex), selQop)) {
                        const bool isTim = (strcmp(g_id.mcc, "222") == 0 && (strcmp(g_id.mnc, "01") == 0 || strcmp(g_id.mnc, "001") == 0));
                        const bool useTcpReg = isTim && g_gm.active;
                        static char sipBuf[1800];
                        String innerStr = g_swu.innerIp().toString();
                        size_t n = g_ims.buildRegister(g_id, innerStr.c_str(), &ch, respHex,
                                                       isAuts ? autsB64 : nullptr,
                                                       g_sipCnonce, g_sipNc++,
                                                       sipBuf, sizeof(sipBuf),
                                                       useTcpReg);
                        if (n > 0) {
                            bool ok = useTcpReg
                                ? gmTcpOpenAndSend(reinterpret_cast<const uint8_t *>(sipBuf), n)
                                : sendSipUdp(reinterpret_cast<const uint8_t *>(sipBuf), n);
                            char txDiag[96];
                            snprintf(txDiag, sizeof(txDiag), "SIP TX %s%s (n=%u gm=%d ok=%d)",
                                     isAuts ? "REGISTER+AUTS" : "REGISTER+AKA",
                                     useTcpReg ? "/TCP" : "",
                                     static_cast<unsigned>(n),
                                     g_gm.active ? 1 : 0, ok ? 1 : 0);
                            g_swu.appendDiag(txDiag);
                        } else {
                            g_swu.appendDiag("SIP buildRegister overflow (n=0)");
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
        char invCid[80] = {0};
        ImsSipClient::extractHeaderValue(msg, "Call-ID", invCid, sizeof(invCid));
        if (g_call.state == CallState::IN_ANSWERED && invCid[0] && strcmp(invCid, g_call.callId) == 0) {
            // Retransmitted INVITE for active call — ignore duplicate logging.
            return;
        }
        char caller[32] = {0};
        ImsSipClient::extractCallerNumber(msg, caller, sizeof(caller));
        String innerStr = g_swu.innerIp().toString();
        static char respBuf[1024];
        char toTag[16];
        snprintf(toTag, sizeof(toTag), "%08lx", static_cast<unsigned long>(esp_random()));

        IPAddress rtpIp;
        uint16_t rtpPort = 0;
        uint8_t chosenPt = 8;
        char codecsSum[96] = {0};
        bool isAmr = false, amrOa = true;
        bool hasSdp = VoicemailManager::parseRemoteSdp(msg, rtpIp, rtpPort, chosenPt, codecsSum, sizeof(codecsSum), &isAmr, &amrOa);
        if (codecsSum[0]) {
            char cdiag[120];
            snprintf(cdiag, sizeof(cdiag), "SDP codecs: %s (pt=%u%s)", codecsSum, chosenPt, isAmr ? " AMR" : "");
            g_swu.appendDiag(cdiag);
        }
        if (hasSdp) {
            char fneedle[16];
            snprintf(fneedle, sizeof(fneedle), "a=fmtp:%u ", chosenPt);
            const char *fp = strstr(msg, fneedle);
            if (fp) {
                char fline[112] = {0};
                const char *fe = strchr(fp, '\r');
                if (!fe) fe = strchr(fp, '\n');
                size_t fl = fe ? static_cast<size_t>(fe - fp) : strlen(fp);
                if (fl >= sizeof(fline)) fl = sizeof(fline) - 1;
                memcpy(fline, fp, fl);
                g_swu.appendDiag(fline);
            }
            char sdpd[64];
            snprintf(sdpd, sizeof(sdpd), "SDP remote=%s:%u", rtpIp.toString().c_str(), rtpPort);
            g_swu.appendDiag(sdpd);
        }
        const bool vmMode = g_vm.isEnabled() && hasSdp;

        const uint16_t sigPort = g_ims.sigContactPort();
        size_t rLen = ImsSipClient::buildSimpleResponse(msg, 100, "Trying", innerStr.c_str(), false, nullptr, respBuf, sizeof(respBuf), -1, false, true, sigPort);
        if (rLen > 0) sendSipUdp(reinterpret_cast<const uint8_t *>(respBuf), rLen);

        rLen = ImsSipClient::buildSimpleResponse(msg, 180, "Ringing", innerStr.c_str(), false, toTag, respBuf, sizeof(respBuf), -1, false, true, sigPort);
        if (rLen > 0) sendSipUdp(reinterpret_cast<const uint8_t *>(respBuf), rLen);

        rLen = ImsSipClient::buildSimpleResponse(msg, 200, "OK", innerStr.c_str(), true, toTag, respBuf, sizeof(respBuf),
                                                 vmMode ? static_cast<int8_t>(chosenPt) : static_cast<int8_t>(-1),
                                                 vmMode && isAmr, amrOa, sigPort);
        if (rLen > 0) sendSipUdp(reinterpret_cast<const uint8_t *>(respBuf), rLen);

        g_call = ActiveCall{};
        g_call.state = CallState::IN_ANSWERED;
        g_call.connectedAtMs = millis();
        uint16_t ahSec = g_vm.config().autoHangupSec;
        g_call.hangupAtMs = (vmMode || ahSec == 0) ? 0UL : (millis() + static_cast<uint32_t>(ahSec) * 1000UL);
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
        if (vmMode) {
            g_vm.startSession(g_call.peer, appNowTimestamp().c_str(), rtpIp, rtpPort, chosenPt, isAmr, amrOa);
            recordCall(false, g_call.peer, "voicemail");
            char cd[80];
            snprintf(cd, sizeof(cd), "CALL RX INVITE %s -> VM (pt=%u%s)", g_call.peer, chosenPt, isAmr ? " AMR" : "");
            g_swu.appendDiag(cd);
        } else {
            char st[32];
            if (ahSec == 0) snprintf(st, sizeof(st), "answered (manual)");
            else snprintf(st, sizeof(st), "answered (%us)", ahSec);
            recordCall(false, g_call.peer, st);
            g_tg.queueNotification(String("[CALL RX] ") + g_call.peer + " (" + st + ")");
            char cd[80];
            snprintf(cd, sizeof(cd), "CALL RX INVITE %s -> 200 OK (%s)", g_call.peer, st);
            g_swu.appendDiag(cd);
        }
    } else if (strncmp(msg, "ACK ", 4) == 0) {
        g_swu.appendDiag("SIP RX ACK");
    } else if (strncmp(msg, "OPTIONS ", 8) == 0 || strncmp(msg, "NOTIFY ", 7) == 0) {
        // Answer P-CSCF OPTIONS probes and Event:reg NOTIFY with 200 OK.
        static char optBuf[768];
        String innerStr = g_swu.innerIp().toString();
        size_t oLen = ImsSipClient::buildSimpleResponse(msg, 200, "OK", innerStr.c_str(), false, nullptr, optBuf, sizeof(optBuf), -1, false, true, g_ims.sigContactPort());
        if (oLen > 0) {
            sendSipUdp(reinterpret_cast<const uint8_t *>(optBuf), oLen);
            g_swu.appendDiag(strncmp(msg, "NOTIFY ", 7) == 0 ? "SIP RX NOTIFY -> 200 OK" : "SIP RX OPTIONS -> 200 OK");
        }
    } else if (strncmp(msg, "BYE ", 4) == 0 || strncmp(msg, "CANCEL ", 7) == 0) {
        static char okBuf[768];
        String innerStr = g_swu.innerIp().toString();
        size_t okLen = ImsSipClient::buildSimpleResponse(msg, 200, "OK", innerStr.c_str(), false, nullptr, okBuf, sizeof(okBuf));
        if (okLen > 0) sendSipUdp(reinterpret_cast<const uint8_t *>(okBuf), okLen);
        g_swu.appendDiag(strncmp(msg, "BYE ", 4) == 0 ? "CALL RX BYE -> 200 OK" : "CALL RX CANCEL -> 200 OK");
        char rsn[96] = {0};
        if (ImsSipClient::extractHeaderValue(msg, "Reason", rsn, sizeof(rsn))) {
            char rd[120];
            snprintf(rd, sizeof(rd), "BYE Reason: %s", rsn);
            g_swu.appendDiag(rd);
        }
        finishVmAndNotify();
        g_call = ActiveCall{};
    } else if (strncmp(msg, "MESSAGE ", 8) == 0) {
        static char okBuf[768];
        size_t okLen = ImsSipClient::buildMessage200Ok(msg, okBuf, sizeof(okBuf));
        if (okLen > 0) {
            sendSipUdp(reinterpret_cast<const uint8_t *>(okBuf), okLen);
        }
        DecodedSms sms;
        if (g_ims.handleInboundMessage(reinterpret_cast<const uint8_t *>(msg), copyLen, sms)) {
            static uint8_t ackSip[1360];
            const bool viaTcp = g_gm.rxViaTcp && g_gm.tcpState == 2;
            const String innerStr = g_swu.innerIp().toString();
            const size_t ackLen = g_ims.buildRpAckMessage(g_id, innerStr.c_str(), msg, sms.rpMsgRef,
                                                          viaTcp, ackSip, sizeof(ackSip));
            const bool sent = ackLen && sendSipUdp(ackSip, ackLen);
            char status[80];
            snprintf(status, sizeof(status), "SMS RX ref=%u: RP-ACK %s (%s)",
                     static_cast<unsigned>(sms.rpMsgRef), sent ? "sent" : "failed", viaTcp ? "TCP" : "UDP");
            g_swu.appendDiag(status);
        } else {
            // Log RP-ACK (0x03) / RP-ERROR (0x05) or other body hex for diagnostics.
            const uint8_t *raw = reinterpret_cast<const uint8_t *>(msg);
            const uint8_t *sep = nullptr;
            for (size_t i = 0; i + 3 < copyLen; ++i) {
                if (raw[i] == '\r' && raw[i + 1] == '\n' &&
                    raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                    sep = raw + i + 4;
                    break;
                }
            }
            if (sep) {
                size_t bLen = copyLen - static_cast<size_t>(sep - raw);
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
    uint64_t fingerprint = sms.deliveryFingerprint;
    if (fingerprint) {
        // Keep identical deliveries on different subscriptions independent.
        const char *subscriber = g_id.iccid[0] ? g_id.iccid : g_id.imsi;
        for (const char *p = subscriber; *p; ++p) {
            fingerprint ^= static_cast<uint8_t>(*p);
            fingerprint *= 1099511628211ULL;
        }
        if (!fingerprint) fingerprint = 1;
        if (g_smsStore.hasReceived(fingerprint)) {
            g_swu.appendDiag("SMS RX: repeat delivery ignored");
            return; // The SIP handler still sends the current delivery's RP-ACK.
        }
    }
    if (g_id.smsc[0] == '\0' && sms.smsc[0] != '\0') {
        snprintf(g_id.smsc, sizeof(g_id.smsc), "%s", sms.smsc);
        char d[64];
        snprintf(d, sizeof(d), "SMSC learned: %s", g_id.smsc);
        g_swu.appendDiag(d);
    }
    g_smsStore.add(false, true, sms.sender, sms.timestamp, sms.text, fingerprint);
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
        if (g_sim.lastDiag()[0]) g_swu.appendDiag(g_sim.lastDiag());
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
    CarrierProfile activeCarrier = g_carriers.resolveOrCreate(g_id.mcc, g_id.mnc);
    Serial.printf("[CARRIER] Saved device profile: %s (%s-%s)\n",
                  activeCarrier.name, activeCarrier.mcc, activeCarrier.mnc);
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
        appSetVowifi(true, nullptr, 0);
    } else if (strcmp(line, "vowifi stop") == 0) {
        appSetVowifi(false, nullptr, 0);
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
                                     g_ims.effectiveSmsc(g_id), num, text,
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
    const char *smsc = g_ims.effectiveSmsc(g_id);
    if (!SmsTpdu::encodeRpDataMo(g_rpMsgRef++, g_tpMsgRef++, smsc, to, text, rpdu, sizeof(rpdu), rpLen)) {
        return false;
    }
    bool sent = false;
    if (g_ims.isRegistered() && g_swu.state() == SwuState::TUNNEL_UP) {
        static uint8_t sipMsg[1300];
        String innerStr = g_swu.innerIp().toString();
        size_t sipLen = g_ims.buildSmsMessage(g_id, innerStr.c_str(), smsc, rpdu, rpLen, sipMsg, sizeof(sipMsg));
        if (sipLen > 0) {
            sent = sendSipUdp(sipMsg, sipLen);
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

static void resetImsSession() {
    finishVmAndNotify();
    resetSipTcp();
    g_gm.reset();
    g_ims.resetRegistration();
    g_akaRetries = 0;
    g_sipRegSent = false;
    g_call = ActiveCall{};
    g_ussd.disconnected();
}

static bool startVowifiAttempt() {
    g_lastTunnelAttempt = millis();
    resetImsSession();
    g_sim.loadIdentity(g_id);
    CarrierProfile prof = g_carriers.resolveOrCreate(g_id.mcc, g_id.mnc);
    g_ims.setCarrierProfile(prof);
    return g_swu.start(g_id, g_epdgOverride.c_str(), g_portOverride ? g_portOverride : prof.initPort, &prof);
}

bool appSetVowifi(bool enable, const char *epdg, uint16_t port) {
    if (!enable) {
        g_swu.stop();
        resetImsSession();
        return true;
    }
    g_epdgOverride = epdg ? epdg : "";
    g_portOverride = port == 4500 || port == 500 ? port : 0;
    return startVowifiAttempt();
}

bool appTunnelControl(bool start) {
    return appSetVowifi(start, nullptr, 0);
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

    bool wasUp = g_swu.wantsAutoReconnect();
    g_swu.stop();
    resetImsSession();

    uint8_t rc = 0;
    char err[96] = {0};
    if (!g_lpa.enableProfile(iccid.c_str(), rc, err, sizeof(err))) {
        if (wasUp) startVowifiAttempt();
        msgOut = String("Switch failed (rc=") + String(rc) + "): " + String(err);
        return false;
    }
    runSimProbe();
    g_lpa.refresh(g_euicc);
    if (wasUp) {
        startVowifiAttempt();
    }
    msgOut = "Switched to " + iccid + " (" + String(g_id.mcc) + "-" + String(g_id.mnc) + ")" +
             (wasUp ? "\nTunnel restarting..." : "");
    return true;
}

TelegramBot &appTelegram() { return g_tg; }
VoicemailManager &appVoicemail() { return g_vm; }
const char *appSipImei() { return g_ims.sipImei(); }

void setup() {
    Serial.begin(115200);
    delay(400);
    Serial.println();
    Serial.println("=== ESP32-SMSoverIP (eUICC LPA + Web :80) ===");
    Serial.printf("ISO 7816-3 pins -> RX=%d, TX=%d, CLK=%d, RST=%d, VCC=%d\n",
                  SIM_IO_GPIO, SIM_IO_TX_GPIO, SIM_CLK_GPIO, SIM_RST_GPIO, SIM_VCC_EN_GPIO);

    g_smsStore.begin();
    g_carriers.begin();
    g_vm.begin();
    g_audioWs.setTxCallback([](const uint8_t *ulaw, size_t len) {
        g_vm.pushLiveTx(ulaw, len);
    });
    g_vm.setLiveRxCallback([](uint8_t pt, const uint8_t *g711, size_t len) {
        if (g_audioWs.hasClient()) g_audioWs.sendAudio(pt, g711, len);
    });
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
    g_audioWs.begin(81);

    printHelp();
    Serial.print("\n> ");
}

void loop() {
    g_web.handleClient();
    g_audioWs.poll();
    if (g_rebootAtMs != 0 && static_cast<int32_t>(millis() - g_rebootAtMs) >= 0) {
        g_swu.appendDiag("System: rebooting ESP32");
        Serial.flush();
        delay(100);
        ESP.restart();
    }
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
            g_registerStarted = millis();
            sendInitialSipRegister();
        } else if (!g_ims.isRegistered() && millis() - g_registerStarted >= 35000) {
            g_lastRegRefreshMs = 0;
            g_swu.requestReconnect("Watchdog: IMS registration timed out");
        } else if (g_ims.isRegistered()) {
            g_watchdogRestarts = 0;
            if (g_lastRegRefreshMs == 0) {
                g_lastRegRefreshMs = millis();
            } else if (millis() - g_lastRegRefreshMs >= 900000UL) {
                g_lastRegRefreshMs = millis();
                const bool isTim = (strcmp(g_id.mcc, "222") == 0 && (strcmp(g_id.mnc, "01") == 0 || strcmp(g_id.mnc, "001") == 0));
                if (isTim && g_gm.active && g_gm.tcpClient && g_gm.tcpState == 2) {
                    static char refBuf[1800];
                    String innerStr = g_swu.innerIp().toString();
                    size_t rn = g_ims.buildRegister(g_id, innerStr.c_str(), nullptr, nullptr, nullptr, nullptr, 0,
                                                    refBuf, sizeof(refBuf), true);
                    if (rn > 0 && gmTcpSendData(reinterpret_cast<const uint8_t *>(refBuf), rn)) {
                        g_swu.appendDiag("SIP TX re-REGISTER/TCP (15m refresh)");
                    } else {
                        g_swu.appendDiag("SIP TX re-REGISTER (15m refresh)");
                        sendInitialSipRegister();
                    }
                } else {
                    g_swu.appendDiag("SIP TX re-REGISTER (15m refresh)");
                    sendInitialSipRegister();
                }
            }
        }
        g_ussd.poll(sendSipAuto);
        if (g_vm.isActive()) {
            IPAddress txIp;
            uint16_t txPort = 0;
            static uint8_t rtpBuf[180];
            size_t rtpLen = 0;
            bool expire = g_vm.poll(txIp, txPort, rtpBuf, sizeof(rtpBuf), rtpLen);
            if (rtpLen > 0) {
                g_swu.sendEspInnerUdp(txIp, txPort, VoicemailManager::kRtpLocalPort, rtpBuf, rtpLen);
            }
            if (expire) {
                appHangupCall();
            }
            g_swu.poll();
        }
        if (g_call.state == CallState::IN_ANSWERED && g_call.hangupAtMs != 0 &&
            static_cast<int32_t>(millis() - g_call.hangupAtMs) >= 0) {
            appHangupCall();
        }
    } else {
        if (g_sipRegSent) {
            g_lastRegRefreshMs = 0;
            resetImsSession();
        }
        if (g_swu.wantsAutoReconnect() && (g_swu.state() == SwuState::ERROR || g_swu.state() == SwuState::IDLE) &&
            millis() - g_lastTunnelAttempt >= 8000) {
            if (WiFi.status() == WL_CONNECTED) {
                g_watchdogRestarts++;
                if (g_watchdogRestarts >= 5) {
                    g_swu.appendDiag("Watchdog: 5 failed restarts -> rebooting ESP32");
                    Serial.flush();
                    delay(200);
                    ESP.restart();
                }
                g_swu.appendDiag("Watchdog: restarting VoWiFi");
                startVowifiAttempt();
            } else {
                g_lastTunnelAttempt = millis();
                if (WiFi.getMode() & WIFI_MODE_STA) WiFi.reconnect();
                else {
                    WiFi.mode(WIFI_AP_STA);
                    if (WIFI_SSID[0]) WiFi.begin(WIFI_SSID, WIFI_PASS);
                    else WiFi.begin();
                }
            }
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
    if (!g_vm.isActive()) delay(5);
}
