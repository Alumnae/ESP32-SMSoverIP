#include "voicemail.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "esp_system.h"

extern "C" {
#include "interf_dec.h"
#include "interf_enc.h"
}

namespace {

// RFC 4867 AMR-NB frame total byte sizes (including 1-byte ToC header) for FT 0..8.
constexpr uint8_t kAmrFrameBytes[16] = {13, 14, 16, 18, 20, 21, 27, 32, 6, 0, 0, 0, 0, 0, 0, 1};

// Pack an opencore-amrnb encoded frame [ToC(F,FT,Q), speech...] into RFC 4867 RTP payload.
size_t packAmrRtp(const uint8_t *frame, size_t frameLen, bool octetAligned, uint8_t *out, size_t outMax) {
    if (!frame || frameLen < 1) return 0;
    if (octetAligned) {
        if (1 + frameLen > outMax) return 0;
        out[0] = 0xF0; // CMR = 15 (no mode request)
        memcpy(out + 1, frame, frameLen);
        return 1 + frameLen;
    }
    // Bandwidth-efficient: 4-bit CMR(1111) + 6-bit ToC(F=0,FT[3:0],Q) + speech bits.
    uint8_t ft = (frame[0] >> 3) & 0x0F;
    uint8_t q  = (frame[0] >> 2) & 0x01;
    static constexpr uint16_t kSpeechBits[16] = {95, 103, 118, 134, 148, 159, 204, 244, 39, 0, 0, 0, 0, 0, 0, 0};
    size_t totalBits = 10 + kSpeechBits[ft];
    size_t totalBytes = (totalBits + 7) / 8;
    if (totalBytes > outMax) return 0;
    memset(out, 0, totalBytes);
    auto setBit = [out](size_t bitIdx, uint8_t val) {
        if (val) out[bitIdx >> 3] |= static_cast<uint8_t>(1U << (7 - (bitIdx & 7)));
    };
    // CMR = 7 (MR122)
    setBit(0, 0); setBit(1, 1); setBit(2, 1); setBit(3, 1);
    setBit(4, 0); // F = 0
    for (int i = 0; i < 4; ++i) setBit(5 + i, (ft >> (3 - i)) & 1);
    setBit(9, q);
    for (size_t i = 0; i < kSpeechBits[ft]; ++i) {
        size_t sByte = 1 + (i >> 3);
        uint8_t bit = (sByte < frameLen) ? ((frame[sByte] >> (7 - (i & 7))) & 1) : 0;
        setBit(10 + i, bit);
    }
    return totalBytes;
}

// Unpack RFC 4867 RTP payload into an opencore-amrnb frame [ToC, speech...].
size_t unpackAmrRtp(const uint8_t *rtpPayload, size_t len, bool octetAligned, uint8_t *out, size_t outMax) {
    if (!rtpPayload || len < 2 || outMax < 32) return 0;
    if (octetAligned) {
        uint8_t toc = rtpPayload[1];
        uint8_t ft = (toc >> 3) & 0x0F;
        uint8_t fLen = kAmrFrameBytes[ft];
        if (fLen == 0 || 1 + fLen > len) return 0;
        memcpy(out, rtpPayload + 1, fLen);
        return fLen;
    }
    // Bandwidth-efficient: skip 4-bit CMR, read F(1), FT(4), Q(1), then speech bits.
    auto getBit = [rtpPayload, len](size_t bitIdx) -> uint8_t {
        size_t b = bitIdx >> 3;
        if (b >= len) return 0;
        return static_cast<uint8_t>((rtpPayload[b] >> (7 - (bitIdx & 7))) & 1);
    };
    uint8_t ft = 0;
    for (int i = 0; i < 4; ++i) ft = static_cast<uint8_t>((ft << 1) | getBit(5 + i));
    uint8_t q = getBit(9);
    uint8_t fLen = kAmrFrameBytes[ft];
    if (fLen == 0 || fLen > outMax) return 0;
    memset(out, 0, fLen);
    out[0] = static_cast<uint8_t>((ft << 3) | (q << 2));
    size_t speechBytes = fLen - 1;
    for (size_t i = 0; i < speechBytes * 8; ++i) {
        if (getBit(10 + i)) out[1 + (i >> 3)] |= static_cast<uint8_t>(1U << (7 - (i & 7)));
    }
    return fLen;
}

inline void putBe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

inline void putBe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

inline void putLe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

inline void putLe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

String jsonEsc(const char *s) {
    String out;
    if (!s) return out;
    for (; *s; ++s) {
        char c = *s;
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "";
        else if (c == '\t') out += " ";
        else out += c;
    }
    return out;
}

// Built-in synthesized 3-tone chime + silence + record beep (1.55 s @ 8 kHz = 12400 samples).
constexpr uint32_t kDefaultGreetSamples = 12400;
int16_t synthDefaultToneSample(uint32_t idx) {
    float freq = 0.0f;
    float env = 1.0f;
    if (idx < 1400) {
        freq = 880.0f; // A5
        env = 1.0f - (static_cast<float>(idx) / 1400.0f) * 0.4f;
    } else if (idx < 2800) {
        freq = 1174.66f; // D6
        env = 1.0f - (static_cast<float>(idx - 1400) / 1400.0f) * 0.4f;
    } else if (idx < 4800) {
        freq = 1318.51f; // E6
        env = 1.0f - (static_cast<float>(idx - 2800) / 2000.0f) * 0.6f;
    } else if (idx >= 9600 && idx < 11800) {
        freq = 1000.0f; // classic record beep
        uint32_t local = idx - 9600;
        if (local < 80) env = static_cast<float>(local) / 80.0f;
        else if (local > 2120) env = static_cast<float>(2200 - local) / 80.0f;
    } else {
        return 0;
    }
    float t = static_cast<float>(idx) / 8000.0f;
    return static_cast<int16_t>(sinf(2.0f * 3.14159265f * freq * t) * 9000.0f * env);
}

// Trailing record beep after a custom greeting (0.35 s = 2800 samples).
constexpr uint32_t kTailBeepSamples = 2800;
int16_t synthTailBeepSample(uint32_t idx) {
    if (idx < 600 || idx >= 2600) return 0;
    uint32_t local = idx - 600;
    float env = 1.0f;
    if (local < 60) env = static_cast<float>(local) / 60.0f;
    else if (local > 1940) env = static_cast<float>(2000 - local) / 60.0f;
    float t = static_cast<float>(local) / 8000.0f;
    return static_cast<int16_t>(sinf(2.0f * 3.14159265f * 1000.0f * t) * 9000.0f * env);
}

} // namespace

int16_t VoicemailManager::ulawToPcm(uint8_t u) {
    u = ~u;
    int t = ((u & 0x0F) << 3) + 0x84;
    t <<= ((u & 0x70) >> 4);
    return static_cast<int16_t>((u & 0x80) ? (0x84 - t) : (t - 0x84));
}

int16_t VoicemailManager::alawToPcm(uint8_t a) {
    a ^= 0x55;
    int t = (a & 0x0F) << 4;
    int seg = (a & 0x70) >> 4;
    if (seg == 0) t += 8;
    else if (seg == 1) t += 0x108;
    else { t += 0x108; t <<= (seg - 1); }
    return static_cast<int16_t>((a & 0x80) ? t : -t);
}

uint8_t VoicemailManager::pcmToUlaw(int16_t pcm) {
    static const int16_t kExpLut[256] = {
        0,0,1,1,2,2,2,2,3,3,3,3,3,3,3,3,
        4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,
        5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,
        5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,
        6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,
        6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,
        6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,
        6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,
        7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7
    };
    int sign = (pcm >> 8) & 0x80;
    int s = sign ? -pcm : pcm;
    if (s > 32635) s = 32635;
    s += 0x84;
    int exp = kExpLut[(s >> 7) & 0xFF];
    int mant = (s >> (exp + 3)) & 0x0F;
    return static_cast<uint8_t>(~(sign | (exp << 4) | mant));
}

uint8_t VoicemailManager::pcmToAlaw(int16_t pcm) {
    int sign = (~pcm >> 8) & 0x80;
    int s = sign ? pcm : (-pcm - 1);
    if (s > 32767) s = 32767;
    int exp = 7;
    for (int mask = 0x4000; (s & mask) == 0 && exp > 0; --exp, mask >>= 1) {}
    int mant = (s >> (exp == 0 ? 4 : (exp + 3))) & 0x0F;
    uint8_t val = static_cast<uint8_t>(sign | (exp << 4) | mant);
    return static_cast<uint8_t>(val ^ 0xD5);
}

void VoicemailManager::buildWavHeader(uint32_t sampleCount, uint8_t out[44]) {
    uint32_t dataBytes = sampleCount * 2U;
    memcpy(out + 0, "RIFF", 4);
    putLe32(out + 4, 36U + dataBytes);
    memcpy(out + 8, "WAVEfmt ", 8);
    putLe32(out + 16, 16U);   // PCM chunk size
    putLe16(out + 20, 1U);    // AudioFormat = 1 (PCM)
    putLe16(out + 22, 1U);    // NumChannels = 1 (mono)
    putLe32(out + 24, 8000U); // SampleRate = 8000 Hz
    putLe32(out + 28, 16000U);// ByteRate = 8000 * 1 * 2
    putLe16(out + 32, 2U);    // BlockAlign = 2
    putLe16(out + 34, 16U);   // BitsPerSample = 16
    memcpy(out + 36, "data", 4);
    putLe32(out + 40, dataBytes);
}

void VoicemailManager::recordPath(uint32_t id, char *out, size_t outMax) {
    snprintf(out, outMax, "%s/rec_%lu.g711", kDir, static_cast<unsigned long>(id));
}

bool VoicemailManager::begin() {
    _mounted = LittleFS.begin(true);
    if (!_mounted) return false;
    if (!LittleFS.exists(kDir)) LittleFS.mkdir(kDir);
    loadConfig();
    loadIndex();
    Serial.printf("[VM] Ready: enabled=%d max=%us recs=%u free=%luB\n",
                  _cfg.enabled ? 1 : 0, _cfg.maxDurationSec,
                  static_cast<unsigned>(_count),
                  static_cast<unsigned long>(LittleFS.totalBytes() - LittleFS.usedBytes()));
    return true;
}

bool VoicemailManager::loadConfig() {
    if (!LittleFS.exists(kCfgPath)) return false;
    File f = LittleFS.open(kCfgPath, "r");
    if (!f) return false;
    String line = f.readStringUntil('\n');
    f.close();
    if (line.endsWith("\r")) line.remove(line.length() - 1);
    String parts[4];
    int n = 0, start = 0;
    while (n < 4) {
        int tab = line.indexOf('\t', start);
        if (tab < 0) { parts[n++] = line.substring(start); break; }
        parts[n++] = line.substring(start, tab);
        start = tab + 1;
    }
    if (n < 2) return false;
    _cfg.enabled = (parts[0].toInt() != 0);
    int sec = parts[1].toInt();
    if (sec < 5) sec = 5;
    if (sec > 90) sec = 90;
    _cfg.maxDurationSec = static_cast<uint16_t>(sec);
    if (n >= 4) {
        // New format: enabled \t maxSec \t autoHangupSec \t greetingText
        int ah = parts[2].toInt();
        if (ah < 0) ah = 0;
        if (ah > 120) ah = 120;
        _cfg.autoHangupSec = static_cast<uint16_t>(ah);
        snprintf(_cfg.greetingText, sizeof(_cfg.greetingText), "%s", parts[3].c_str());
    } else if (n == 3) {
        // Legacy format: enabled \t maxSec \t greetingText
        snprintf(_cfg.greetingText, sizeof(_cfg.greetingText), "%s", parts[2].c_str());
    }
    return true;
}

bool VoicemailManager::saveConfigFile() const {
    if (!_mounted) return false;
    File f = LittleFS.open(kCfgPath, "w");
    if (!f) return false;
    String txt = _cfg.greetingText;
    txt.replace('\t', ' ');
    txt.replace('\r', ' ');
    txt.replace('\n', ' ');
    f.printf("%d\t%u\t%u\t%s\n", _cfg.enabled ? 1 : 0, _cfg.maxDurationSec, _cfg.autoHangupSec, txt.c_str());
    f.close();
    return true;
}

void VoicemailManager::saveConfig(bool enabled, uint16_t maxDurationSec, uint16_t autoHangupSec, const char *greetingText) {
    _cfg.enabled = enabled;
    if (maxDurationSec < 5) maxDurationSec = 5;
    if (maxDurationSec > 90) maxDurationSec = 90;
    _cfg.maxDurationSec = maxDurationSec;
    if (autoHangupSec > 120) autoHangupSec = 120;
    _cfg.autoHangupSec = autoHangupSec;
    if (greetingText) snprintf(_cfg.greetingText, sizeof(_cfg.greetingText), "%s", greetingText);
    saveConfigFile();
}

bool VoicemailManager::loadIndex() {
    _count = 0;
    _nextId = 1;
    if (!LittleFS.exists(kIndexPath)) return false;
    File f = LittleFS.open(kIndexPath, "r");
    if (!f) return false;
    while (f.available() && _count < kMaxRecords) {
        String line = f.readStringUntil('\n');
        if (line.endsWith("\r")) line.remove(line.length() - 1);
        if (line.length() == 0) continue;
        String parts[6];
        int n = 0, start = 0;
        while (n < 6) {
            int tab = line.indexOf('\t', start);
            if (tab < 0) { parts[n++] = line.substring(start); break; }
            parts[n++] = line.substring(start, tab);
            start = tab + 1;
        }
        if (n < 6) continue;
        VmRecord &r = _records[_count];
        r.id = static_cast<uint32_t>(strtoul(parts[0].c_str(), nullptr, 10));
        snprintf(r.timestamp, sizeof(r.timestamp), "%s", parts[1].c_str());
        snprintf(r.peer, sizeof(r.peer), "%s", parts[2].c_str());
        r.pt = static_cast<uint8_t>(parts[3].toInt());
        r.durationSec = static_cast<uint16_t>(parts[4].toInt());
        r.bytes = static_cast<uint32_t>(strtoul(parts[5].c_str(), nullptr, 10));
        char path[48];
        recordPath(r.id, path, sizeof(path));
        if (!LittleFS.exists(path)) continue;
        if (r.id >= _nextId) _nextId = r.id + 1;
        _count++;
    }
    f.close();
    return true;
}

bool VoicemailManager::saveIndex() const {
    if (!_mounted) return false;
    File f = LittleFS.open(kIndexPath, "w");
    if (!f) return false;
    for (size_t i = 0; i < _count; ++i) {
        const VmRecord &r = _records[i];
        f.printf("%lu\t%s\t%s\t%u\t%u\t%lu\n",
                 static_cast<unsigned long>(r.id), r.timestamp, r.peer,
                 r.pt, r.durationSec, static_cast<unsigned long>(r.bytes));
    }
    f.close();
    return true;
}

void VoicemailManager::ensureSpace() {
    while (_count > 0 &&
           (_count >= kMaxRecords ||
            (LittleFS.totalBytes() - LittleFS.usedBytes()) < kMinFreeBytes)) {
        char path[48];
        recordPath(_records[0].id, path, sizeof(path));
        LittleFS.remove(path);
        for (size_t i = 1; i < _count; ++i) _records[i - 1] = _records[i];
        _count--;
    }
}

bool VoicemailManager::parseRemoteSdp(const char *sipMsg, IPAddress &ipOut, uint16_t &portOut,
                                      uint8_t &chosenPtOut, char *codecsSummary, size_t summaryMax,
                                      bool *isAmrOut, bool *octetAlignedOut) {
    ipOut = IPAddress(0, 0, 0, 0);
    portOut = 0;
    chosenPtOut = 8; // Default PCMA (widest EU IMS support)
    if (isAmrOut) *isAmrOut = false;
    if (octetAlignedOut) *octetAlignedOut = true;
    if (codecsSummary && summaryMax > 0) codecsSummary[0] = '\0';
    if (!sipMsg) return false;
    const char *sdp = strstr(sipMsg, "\r\n\r\n");
    if (!sdp) return false;
    sdp += 4;

    bool hasPcma = false, hasPcmu = false;
    uint8_t amrPts[6] = {0};
    bool amrOa[6] = {false};
    size_t amrCnt = 0;
    size_t sp = 0;
    const char *p = sdp;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? static_cast<size_t>(nl - p) : strlen(p);
        char line[128];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        if (len > 0 && line[len - 1] == '\r') line[len - 1] = '\0';

        if (strncmp(line, "c=IN IP4 ", 9) == 0) {
            ipOut.fromString(line + 9);
        } else if (strncmp(line, "m=audio ", 8) == 0) {
            portOut = static_cast<uint16_t>(atoi(line + 8));
            if (strstr(line, " 8 ") || (len >= 2 && strcmp(line + len - 2, " 8") == 0)) hasPcma = true;
            if (strstr(line, " 0 ") || (len >= 2 && strcmp(line + len - 2, " 0") == 0)) hasPcmu = true;
        } else if (strncmp(line, "a=rtpmap:", 9) == 0) {
            uint8_t ptNum = static_cast<uint8_t>(atoi(line + 9));
            if (codecsSummary && sp + 2 < summaryMax) {
                if (sp > 0) codecsSummary[sp++] = ',';
                char *sp2 = strchr(line + 9, ' ');
                if (sp2) {
                    size_t ptLen = static_cast<size_t>(sp2 - (line + 9));
                    char *sl = strchr(sp2 + 1, '/');
                    size_t nmLen = sl ? static_cast<size_t>(sl - (sp2 + 1)) : strlen(sp2 + 1);
                    int w = snprintf(codecsSummary + sp, summaryMax - sp, "%.*s:%.*s",
                                     static_cast<int>(ptLen), line + 9,
                                     static_cast<int>(nmLen), sp2 + 1);
                    if (w > 0) sp += static_cast<size_t>(w);
                    if (sp >= summaryMax) sp = summaryMax - 1;
                }
            }
            if (strcasestr(line, "PCMA")) hasPcma = true;
            if (strcasestr(line, "PCMU")) hasPcmu = true;
            if (strcasestr(line, " AMR/8000") && amrCnt < 6) {
                amrPts[amrCnt] = ptNum;
                amrOa[amrCnt] = false;
                amrCnt++;
            }
        } else if (strncmp(line, "a=fmtp:", 7) == 0) {
            uint8_t fpt = static_cast<uint8_t>(atoi(line + 7));
            for (size_t i = 0; i < amrCnt; ++i) {
                if (amrPts[i] == fpt) {
                    if (strcasestr(line, "octet-align=1")) amrOa[i] = true;
                    if (codecsSummary && sp + 2 < summaryMax) {
                        int w = snprintf(codecsSummary + sp, summaryMax - sp, "(%s)",
                                         amrOa[i] ? "oa1" : "oa0");
                        if (w > 0) sp += static_cast<size_t>(w);
                        if (sp >= summaryMax) sp = summaryMax - 1;
                    }
                }
            }
        } else if (strncmp(line, "a=ptime:", 8) == 0) {
            if (codecsSummary && sp + 2 < summaryMax) {
                int w = snprintf(codecsSummary + sp, summaryMax - sp, ",ptime=%d", atoi(line + 8));
                if (w > 0) sp += static_cast<size_t>(w);
                if (sp >= summaryMax) sp = summaryMax - 1;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (hasPcma) {
        chosenPtOut = 8;
    } else if (hasPcmu) {
        chosenPtOut = 0;
    } else if (amrCnt > 0) {
        // Prefer octet-align=1 if offered, else first AMR/8000 PT.
        size_t pick = 0;
        for (size_t i = 0; i < amrCnt; ++i) {
            if (amrOa[i]) { pick = i; break; }
        }
        chosenPtOut = amrPts[pick];
        if (isAmrOut) *isAmrOut = true;
        if (octetAlignedOut) *octetAlignedOut = amrOa[pick];
    } else {
        chosenPtOut = 8;
    }
    return (portOut != 0 && ipOut != IPAddress(0, 0, 0, 0));
}

bool VoicemailManager::startSession(const char *peer, const char *timestamp,
                                    const IPAddress &remoteIp, uint16_t remotePort, uint8_t pt,
                                    bool isAmr, bool octetAligned) {
    if (!_mounted || !_cfg.enabled) return false;
    finishSession(nullptr);
    ensureSpace();

    _active = VmRecord{};
    _active.id = _nextId++;
    snprintf(_active.peer, sizeof(_active.peer), "%s", (peer && peer[0]) ? peer : "unknown");
    snprintf(_active.timestamp, sizeof(_active.timestamp), "%s", (timestamp && timestamp[0]) ? timestamp : "");
    _activeAmr = isAmr;
    _activeOctetAligned = octetAligned;
    _activePt = isAmr ? pt : ((pt == 0) ? 0 : 8);
    // AMR-NB recordings are decoded to 8 kHz u-law in LittleFS for universal WAV playback.
    _active.pt = isAmr ? 0 : _activePt;
    _remoteIp = remoteIp;
    _remotePort = remotePort;
    _rtpSsrc = esp_random();
    _rtpSeq = static_cast<uint16_t>(esp_random() & 0xFFFF);
    _rtpTs = esp_random();
    _greetSampleIdx = 0;
    _recBufLen = 0;
    _txPkts = 0;
    _rxPkts = 0;
    _decodedPkts = 0;
    _loggedRx = false;
    _loggedTx = false;
    _loggedSym = false;
    snprintf(_lastDiag, sizeof(_lastDiag), "SDP dst=%s:%u pt=%u amr=%d oa=%d",
             remoteIp.toString().c_str(), remotePort, _activePt, isAmr ? 1 : 0, octetAligned ? 1 : 0);
    _nextTxMs = millis() + 250UL; // Brief settle delay after 200 OK
    _lastRxRtpMs = millis();

    _amrSilenceLen = 0;
    if (isAmr) {
        _amrEnc = Encoder_Interface_init(0);
        _amrDec = Decoder_Interface_init();
        if (_amrEnc) {
            static const int16_t kZeroPcm[160] = {0};
            uint8_t amrFrame[36];
            int fLen = Encoder_Interface_Encode(_amrEnc, MR122, kZeroPcm, amrFrame, 0);
            if (fLen > 0) {
                _amrSilenceLen = packAmrRtp(amrFrame, static_cast<size_t>(fLen),
                                            _activeOctetAligned, _amrSilence, sizeof(_amrSilence));
            }
        }
    }
    if (LittleFS.exists(kGreetPath)) {
        _greetFile = LittleFS.open(kGreetPath, "r");
    }
    _state = State::GREETING;
    return true;
}

uint8_t VoicemailManager::nextGreetingSample(bool &done) {
    int16_t pcm = 0;
    const bool wantUlaw = (_activeAmr || _activePt == 0);
    if (_greetFile && _greetFile.available()) {
        uint8_t u = static_cast<uint8_t>(_greetFile.read());
        return wantUlaw ? u : ulawToAlaw(u);
    }
    if (_greetFile) {
        // Custom greeting finished: play trailing record beep.
        if (_greetSampleIdx < kTailBeepSamples) {
            pcm = synthTailBeepSample(_greetSampleIdx++);
            return wantUlaw ? pcmToUlaw(pcm) : pcmToAlaw(pcm);
        }
        _greetFile.close();
        done = true;
        return wantUlaw ? 0xFF : 0xD5;
    }
    // Built-in synthesized chime + beep.
    if (_greetSampleIdx < kDefaultGreetSamples) {
        pcm = synthDefaultToneSample(_greetSampleIdx++);
        return wantUlaw ? pcmToUlaw(pcm) : pcmToAlaw(pcm);
    }
    done = true;
    return wantUlaw ? 0xFF : 0xD5;
}

void VoicemailManager::flushRecBuf() {
    if (_recFile && _recBufLen > 0) {
        size_t w = _recFile.write(_recBuf, _recBufLen);
        _active.bytes += static_cast<uint32_t>(w);
        _recBufLen = 0;
    }
}

void VoicemailManager::onRtpPacket(const uint8_t *rtp, size_t len, const IPAddress *srcIp, uint16_t srcPort) {
    if (_state == State::IDLE || !rtp || len < 12) return;
    uint8_t version = (rtp[0] >> 6) & 0x03;
    if (version != 2) return;
    // Symmetric RTP: reply to the exact media IP:port the carrier sends RTP from.
    if (srcIp && srcPort != 0 && (*srcIp != _remoteIp || srcPort != _remotePort)) {
        if (!_loggedSym) {
            _loggedSym = true;
            snprintf(_lastDiag, sizeof(_lastDiag), "SYM %s:%u->%s:%u",
                     _remoteIp.toString().c_str(), _remotePort, srcIp->toString().c_str(), srcPort);
        }
        _remoteIp = *srcIp;
        _remotePort = srcPort;
    }
    _rxPkts++;
    bool hasExt = (rtp[0] & 0x10) != 0;
    uint8_t csrcCount = rtp[0] & 0x0F;
    size_t hdrLen = 12 + static_cast<size_t>(csrcCount) * 4;
    if (hdrLen > len) return;
    if (hasExt) {
        if (hdrLen + 4 > len) return;
        uint16_t extWords = static_cast<uint16_t>((rtp[hdrLen + 2] << 8) | rtp[hdrLen + 3]);
        hdrLen += 4 + static_cast<size_t>(extWords) * 4;
        if (hdrLen > len) return;
    }
    _lastRxRtpMs = millis();
    if (!_loggedRx) {
        _loggedRx = true;
        const uint8_t *p = rtp + hdrLen;
        size_t pl = len - hdrLen;
        snprintf(_lastDiag, sizeof(_lastDiag), "RX pt=%u len=%u src=%s:%u b=%02X%02X%02X%02X",
                 rtp[1] & 0x7F, static_cast<unsigned>(pl),
                 srcIp ? srcIp->toString().c_str() : "?", srcPort,
                 pl > 0 ? p[0] : 0, pl > 1 ? p[1] : 0, pl > 2 ? p[2] : 0, pl > 3 ? p[3] : 0);
    }
    uint8_t pt = rtp[1] & 0x7F;
    const uint8_t *audio = rtp + hdrLen;
    size_t audioLen = len - hdrLen;
    if (audioLen == 0) return;

    // Stream live RX audio immediately (even during GREETING, not only RECORDING).
    if (_liveRxCb && (pt == 0 || pt == 8)) {
        _liveRxCb(pt, audio, audioLen);
    }
    if (_state != State::RECORDING || (!_recFile && !_psramRec)) return;

    if (_activeAmr && _amrDec && pt == _activePt) {
        uint8_t amrFrame[36];
        if (unpackAmrRtp(audio, audioLen, _activeOctetAligned, amrFrame, sizeof(amrFrame)) > 0) {
            int16_t pcm[160];
            uint8_t ulawFrame[160];
            Decoder_Interface_Decode(_amrDec, amrFrame, pcm, 0);
            _decodedPkts++;
            for (int i = 0; i < 160; ++i) {
                uint8_t u = pcmToUlaw(pcm[i]);
                ulawFrame[i] = u;
                if (_psramRec && _psramRecLen < _psramRecCap) {
                    _psramRec[_psramRecLen++] = u;
                } else if (_recFile) {
                    _recBuf[_recBufLen++] = u;
                    if (_recBufLen >= sizeof(_recBuf)) flushRecBuf();
                }
            }
            if (_liveRxCb) _liveRxCb(0, ulawFrame, 160);
        }
        return;
    }

    if (pt != 0 && pt != 8) return; // Only record G.711 PCMU/PCMA
    _active.pt = pt;
    if (_psramRec) {
        size_t avail = (_psramRecCap > _psramRecLen) ? (_psramRecCap - _psramRecLen) : 0;
        size_t cp = (audioLen < avail) ? audioLen : avail;
        if (cp > 0) {
            memcpy(_psramRec + _psramRecLen, audio, cp);
            _psramRecLen += cp;
        }
        return;
    }
    for (size_t i = 0; i < audioLen; ++i) {
        _recBuf[_recBufLen++] = audio[i];
        if (_recBufLen >= sizeof(_recBuf)) flushRecBuf();
    }
}

bool VoicemailManager::poll(IPAddress &txIpOut, uint16_t &txPortOut,
                            uint8_t *rtpOut, size_t rtpMax, size_t &rtpLenOut) {
    rtpLenOut = 0;
    if (_state == State::IDLE) return false;
    uint32_t now = millis();

    if (_state == State::GREETING && static_cast<int32_t>(now - _nextTxMs) >= 0) {
        if (rtpOut && rtpMax >= 172 && _remotePort != 0) {
            rtpOut[0] = 0x80; // V=2
            rtpOut[1] = static_cast<uint8_t>((_txPkts == 0 ? 0x80 : 0x00) | _activePt);
            putBe16(rtpOut + 2, _rtpSeq++);
            putBe32(rtpOut + 4, _rtpTs);
            _rtpTs += 160;
            putBe32(rtpOut + 8, _rtpSsrc);
            bool done = false;
            if (_activeAmr && _amrEnc) {
                int16_t pcm[160];
                for (size_t i = 0; i < 160; ++i) {
                    uint8_t u = done ? 0xFF : nextGreetingSample(done);
                    pcm[i] = ulawToPcm(u);
                }
                uint8_t amrFrame[36];
                int fLen = Encoder_Interface_Encode(_amrEnc, MR122, pcm, amrFrame, 0);
                size_t pLen = (fLen > 0) ? packAmrRtp(amrFrame, static_cast<size_t>(fLen),
                                                      _activeOctetAligned, rtpOut + 12, rtpMax - 12) : 0;
                rtpLenOut = 12 + pLen;
                if (!_loggedTx && pLen > 0) {
                    _loggedTx = true;
                    Serial.printf("[VM] TX0 pt=%u fLen=%d pLen=%u dst=%s:%u b=%02X%02X%02X%02X\n",
                                  _activePt, fLen, static_cast<unsigned>(pLen),
                                  _remoteIp.toString().c_str(), _remotePort,
                                  rtpOut[12], pLen > 1 ? rtpOut[13] : 0, pLen > 2 ? rtpOut[14] : 0, pLen > 3 ? rtpOut[15] : 0);
                }
            } else {
                for (size_t i = 0; i < 160; ++i) {
                    if (done) {
                        rtpOut[12 + i] = (_activePt == 0) ? 0xFF : 0xD5;
                    } else {
                        rtpOut[12 + i] = nextGreetingSample(done);
                    }
                }
                rtpLenOut = 172;
            }
            if (rtpLenOut > 12) _txPkts++;
            txIpOut = _remoteIp;
            txPortOut = _remotePort;
            _nextTxMs += 20UL;
            if (static_cast<int32_t>(now - _nextTxMs) > 60) _nextTxMs = now + 20UL;

            if (done) {
                _psramRecLen = 0;
                _psramRecCap = static_cast<size_t>(_cfg.maxDurationSec) * 8000UL + 16000UL;
                if (_psramRec) { free(_psramRec); _psramRec = nullptr; }
                _psramRec = static_cast<uint8_t *>(ps_malloc(_psramRecCap));
                if (!_psramRec) {
                    _psramRecCap = 0;
                    char path[48];
                    recordPath(_active.id, path, sizeof(path));
                    _recFile = LittleFS.open(path, "w");
                }
                _recBufLen = 0;
                _recStartMs = now;
                _lastRxRtpMs = now;
                _state = State::RECORDING;
                Serial.printf("[VM] Greeting done -> recording (%s, cap=%u)\n",
                              _psramRec ? "PSRAM" : "LittleFS",
                              static_cast<unsigned>(_psramRecCap));
            }
        }
        return false;
    }

    if (_state == State::RECORDING) {
        // Keep bidirectional RTP alive with silent frames every 20 ms during recording
        // so carrier SBCs/MGWs do not drop the call for unidirectional media.
        if (static_cast<int32_t>(now - _nextTxMs) >= 0 && rtpOut && rtpMax >= 172 && _remotePort != 0) {
            rtpOut[0] = 0x80; // V=2
            rtpOut[1] = _activePt;
            putBe16(rtpOut + 2, _rtpSeq++);
            putBe32(rtpOut + 4, _rtpTs);
            _rtpTs += 160;
            putBe32(rtpOut + 8, _rtpSsrc);
            if (_activeAmr && _amrEnc && (_dtmfLowHz > 0.0f || _dtmfQHead != _dtmfQTail || _liveTxHead != _liveTxTail)) {
                int16_t pcm[160];
                for (size_t i = 0; i < 160; ++i) {
                    uint8_t u = 0xFF;
                    nextDtmfOrLiveSample(u);
                    pcm[i] = ulawToPcm(u);
                }
                uint8_t amrFrame[36];
                int fLen = Encoder_Interface_Encode(_amrEnc, MR122, pcm, amrFrame, 0);
                size_t pLen = (fLen > 0) ? packAmrRtp(amrFrame, static_cast<size_t>(fLen),
                                                      _activeOctetAligned, rtpOut + 12, rtpMax - 12) : 0;
                rtpLenOut = 12 + pLen;
            } else if (_activeAmr && _amrSilenceLen > 0 && 12 + _amrSilenceLen <= rtpMax) {
                memcpy(rtpOut + 12, _amrSilence, _amrSilenceLen);
                rtpLenOut = 12 + _amrSilenceLen;
            } else if (!_activeAmr) {
                if (_dtmfLowHz > 0.0f || _dtmfQHead != _dtmfQTail || _liveTxHead != _liveTxTail) {
                    for (size_t i = 0; i < 160; ++i) {
                        uint8_t u = 0xFF;
                        if (nextDtmfOrLiveSample(u)) {
                            rtpOut[12 + i] = (_activePt == 0) ? u : ulawToAlaw(u);
                        } else {
                            rtpOut[12 + i] = (_activePt == 0) ? 0xFF : 0xD5;
                        }
                    }
                } else {
                    memset(rtpOut + 12, (_activePt == 0) ? 0xFF : 0xD5, 160);
                }
                rtpLenOut = 172;
            }
            if (rtpLenOut > 12) _txPkts++;
            txIpOut = _remoteIp;
            txPortOut = _remotePort;
            _nextTxMs += 20UL;
            if (static_cast<int32_t>(now - _nextTxMs) > 60) _nextTxMs = now + 20UL;
        }
        uint32_t elapsed = now - _recStartMs;
        uint32_t maxMs = static_cast<uint32_t>(_cfg.maxDurationSec) * 1000UL;
        if (elapsed >= maxMs || (now - _lastRxRtpMs) > 4000UL) {
            return true; // Caller should hang up (BYE) and call finishSession()
        }
        if (!_psramRec && (LittleFS.totalBytes() - LittleFS.usedBytes()) < 32768UL) {
            return true; // Protect LittleFS from filling completely
        }
    }
    return false;
}

bool VoicemailManager::finishSession(VmRecord *completedOut) {
    if (_state == State::IDLE) return false;
    if (_greetFile) _greetFile.close();
    if (_amrEnc) { Encoder_Interface_exit(_amrEnc); _amrEnc = nullptr; }
    if (_amrDec) { Decoder_Interface_exit(_amrDec); _amrDec = nullptr; }
    _activeAmr = false;
    bool saved = false;
    if (_psramRec) {
        char path[48];
        recordPath(_active.id, path, sizeof(path));
        if (_psramRecLen >= 4000U && _count < kMaxRecords) {
            File f = LittleFS.open(path, "w");
            if (f) {
                size_t written = 0;
                while (written < _psramRecLen) {
                    size_t chunk = (_psramRecLen - written > 4096) ? 4096 : (_psramRecLen - written);
                    size_t w = f.write(_psramRec + written, chunk);
                    if (w == 0) break;
                    written += w;
                }
                f.close();
                _active.bytes = static_cast<uint32_t>(written);
                _active.durationSec = static_cast<uint16_t>((_active.bytes + 4000U) / 8000U);
                if (_active.bytes >= 4000U) {
                    _records[_count++] = _active;
                    saveIndex();
                    saved = true;
                    if (completedOut) *completedOut = _active;
                    Serial.printf("[VM] Saved (PSRAM->FS) id=%lu from=%s dur=%us (%luB)\n",
                                  static_cast<unsigned long>(_active.id), _active.peer,
                                  _active.durationSec, static_cast<unsigned long>(_active.bytes));
                } else {
                    LittleFS.remove(path);
                }
            }
        }
        free(_psramRec);
        _psramRec = nullptr;
        _psramRecLen = 0;
        _psramRecCap = 0;
    } else if (_recFile) {
        flushRecBuf();
        _recFile.close();
        _active.durationSec = static_cast<uint16_t>((_active.bytes + 4000U) / 8000U);
        char path[48];
        recordPath(_active.id, path, sizeof(path));
        if (_active.bytes >= 4000U && _count < kMaxRecords) {
            _records[_count++] = _active;
            saveIndex();
            saved = true;
            if (completedOut) *completedOut = _active;
            Serial.printf("[VM] Saved id=%lu from=%s dur=%us (%luB)\n",
                          static_cast<unsigned long>(_active.id), _active.peer,
                          _active.durationSec, static_cast<unsigned long>(_active.bytes));
        } else {
            LittleFS.remove(path);
        }
    }
    _state = State::IDLE;
    _recBufLen = 0;
    return saved;
}

const char *VoicemailManager::stateName() const {
    switch (_state) {
        case State::GREETING: return "GREETING";
        case State::RECORDING: return "RECORDING";
        default: return "IDLE";
    }
}

bool VoicemailManager::hasCustomGreeting() const {
    return _mounted && LittleFS.exists(kGreetPath);
}

size_t VoicemailManager::customGreetingBytes() const {
    if (!hasCustomGreeting()) return 0;
    File f = LittleFS.open(kGreetPath, "r");
    if (!f) return 0;
    size_t sz = f.size();
    f.close();
    return sz;
}

bool VoicemailManager::beginGreetingUpload() {
    if (!_mounted) return false;
    if (_uploadFile) _uploadFile.close();
    _uploadBytes = 0;
    _uploadFile = LittleFS.open(kGreetPath, "w");
    return static_cast<bool>(_uploadFile);
}

bool VoicemailManager::writeGreetingChunk(const uint8_t *data, size_t len) {
    if (!_uploadFile || !data || len == 0) return false;
    // Cap custom greeting at 20 seconds (160 KB @ 8 kHz G.711).
    if (_uploadBytes + len > 160000UL) return false;
    size_t w = _uploadFile.write(data, len);
    _uploadBytes += w;
    return w == len;
}

bool VoicemailManager::endGreetingUpload() {
    if (!_uploadFile) return false;
    _uploadFile.flush();
    _uploadFile.close();
    if (_uploadBytes < 800U) {
        LittleFS.remove(kGreetPath);
        _uploadBytes = 0;
        return false;
    }
    _uploadBytes = 0;
    return true;
}

bool VoicemailManager::clearCustomGreeting() {
    if (!_mounted) return false;
    return LittleFS.exists(kGreetPath) ? LittleFS.remove(kGreetPath) : true;
}

const VmRecord *VoicemailManager::findById(uint32_t id) const {
    for (size_t i = 0; i < _count; ++i) {
        if (_records[i].id == id) return &_records[i];
    }
    return nullptr;
}

bool VoicemailManager::deleteById(uint32_t id) {
    for (size_t i = 0; i < _count; ++i) {
        if (_records[i].id == id) {
            char path[48];
            recordPath(id, path, sizeof(path));
            LittleFS.remove(path);
            for (size_t j = i + 1; j < _count; ++j) _records[j - 1] = _records[j];
            _count--;
            saveIndex();
            return true;
        }
    }
    return false;
}

String VoicemailManager::toJson() const {
    size_t total = _mounted ? LittleFS.totalBytes() : 0;
    size_t used = _mounted ? LittleFS.usedBytes() : 0;
    size_t freeB = (total > used) ? (total - used) : 0;
    size_t greetB = customGreetingBytes();

    String out = "{\"enabled\":" + String(_cfg.enabled ? "true" : "false") +
                 ",\"state\":\"" + String(stateName()) + "\"" +
                 ",\"maxDurationSec\":" + String(_cfg.maxDurationSec) +
                 ",\"autoHangupSec\":" + String(_cfg.autoHangupSec) +
                 ",\"greetingText\":\"" + jsonEsc(_cfg.greetingText) + "\"" +
                 ",\"hasGreeting\":" + String(greetB > 0 ? "true" : "false") +
                 ",\"greetingSec\":" + String(greetB / 8000.0f, 1) +
                 ",\"freeBytes\":" + String(static_cast<unsigned long>(freeB)) +
                 ",\"totalBytes\":" + String(static_cast<unsigned long>(total)) +
                 ",\"txPkts\":" + String(static_cast<unsigned long>(_txPkts)) +
                 ",\"rxPkts\":" + String(static_cast<unsigned long>(_rxPkts)) +
                 ",\"decodedPkts\":" + String(static_cast<unsigned long>(_decodedPkts)) +
                 ",\"lastDiag\":\"" + jsonEsc(_lastDiag) + "\"" +
                 ",\"records\":[";
    for (size_t i = 0; i < _count; ++i) {
        const VmRecord &r = _records[_count - 1 - i]; // newest first
        if (i > 0) out += ",";
        out += "{\"id\":" + String(static_cast<unsigned long>(r.id)) +
               ",\"timestamp\":\"" + jsonEsc(r.timestamp) + "\"" +
               ",\"peer\":\"" + jsonEsc(r.peer) + "\"" +
               ",\"pt\":" + String(r.pt) +
               ",\"durationSec\":" + String(r.durationSec) +
               ",\"bytes\":" + String(static_cast<unsigned long>(r.bytes)) + "}";
    }
    out += "]}";
    return out;
}

bool VoicemailManager::queueDtmf(char digit) {
    if (_state == State::IDLE) return false;
    bool valid = (digit >= '0' && digit <= '9') || digit == '*' || digit == '#' ||
                 (digit >= 'A' && digit <= 'D') || (digit >= 'a' && digit <= 'd');
    if (!valid) return false;
    if (digit >= 'a' && digit <= 'd') digit = static_cast<char>(digit - 'a' + 'A');
    size_t next = (_dtmfQHead + 1) % sizeof(_dtmfQueue);
    if (next == _dtmfQTail) return false;
    _dtmfQueue[_dtmfQHead] = digit;
    _dtmfQHead = next;
    return true;
}

void VoicemailManager::pushLiveTx(const uint8_t *ulaw, size_t len) {
    if (_state == State::IDLE || !ulaw || len == 0) return;
    for (size_t i = 0; i < len; ++i) {
        size_t next = (_liveTxHead + 1) % sizeof(_liveTxBuf);
        if (next == _liveTxTail) break; // drop overflow
        _liveTxBuf[_liveTxHead] = ulaw[i];
        _liveTxHead = next;
    }
}

bool VoicemailManager::nextDtmfOrLiveSample(uint8_t &outUlaw) {
    // 1. In-band ITU-T DTMF tone (180 ms tone + 60 ms silence = 1920 samples @ 8 kHz).
    if (_dtmfLowHz == 0.0f && _dtmfQHead != _dtmfQTail) {
        char d = _dtmfQueue[_dtmfQTail];
        _dtmfQTail = (_dtmfQTail + 1) % sizeof(_dtmfQueue);
        _dtmfSampleIdx = 0;
        static constexpr float kLow[4]  = {697.0f, 770.0f, 852.0f, 941.0f};
        static constexpr float kHigh[4] = {1209.0f, 1336.0f, 1477.0f, 1633.0f};
        int r = -1, c = -1;
        switch (d) {
            case '1': r = 0; c = 0; break; case '2': r = 0; c = 1; break; case '3': r = 0; c = 2; break; case 'A': r = 0; c = 3; break;
            case '4': r = 1; c = 0; break; case '5': r = 1; c = 1; break; case '6': r = 1; c = 2; break; case 'B': r = 1; c = 3; break;
            case '7': r = 2; c = 0; break; case '8': r = 2; c = 1; break; case '9': r = 2; c = 2; break; case 'C': r = 2; c = 3; break;
            case '*': r = 3; c = 0; break; case '0': r = 3; c = 1; break; case '#': r = 3; c = 2; break; case 'D': r = 3; c = 3; break;
        }
        if (r >= 0 && c >= 0) {
            _dtmfLowHz = kLow[r];
            _dtmfHighHz = kHigh[c];
        }
    }
    if (_dtmfLowHz > 0.0f) {
        if (_dtmfSampleIdx < 1440) { // 180 ms tone
            float t = static_cast<float>(_dtmfSampleIdx) / 8000.0f;
            float s = (sinf(2.0f * 3.14159265f * _dtmfLowHz * t) +
                       sinf(2.0f * 3.14159265f * _dtmfHighHz * t)) * 6500.0f;
            outUlaw = pcmToUlaw(static_cast<int16_t>(s));
        } else {
            outUlaw = 0xFF; // 60 ms inter-digit gap
        }
        _dtmfSampleIdx++;
        if (_dtmfSampleIdx >= 1920) {
            _dtmfLowHz = 0.0f;
            _dtmfHighHz = 0.0f;
            _dtmfSampleIdx = 0;
        }
        return true;
    }
    // 2. Live browser microphone u-law audio.
    if (_liveTxHead != _liveTxTail) {
        outUlaw = _liveTxBuf[_liveTxTail];
        _liveTxTail = (_liveTxTail + 1) % sizeof(_liveTxBuf);
        return true;
    }
    return false;
}
