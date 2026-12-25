#include "euicc_lpa.h"

#include <stdio.h>
#include <string.h>

namespace {

// Standard GSMA SGP.22 ISD-R AID.
static const uint8_t kIsdRAid[] = {
    0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10,
    0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00
};

int digitVal(char c) {
    return (c >= '0' && c <= '9') ? (c - '0') : -1;
}

void copyAsciiClean(const uint8_t *src, size_t len, char *dst, size_t dstMax) {
    if (!dst || dstMax == 0) return;
    size_t n = (len < dstMax - 1) ? len : (dstMax - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void bytesToHex(const uint8_t *src, size_t len, char *dst, size_t dstMax) {
    if (!dst || dstMax == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 3 <= dstMax; ++i) {
        snprintf(dst + pos, dstMax - pos, "%02X", src[i]);
        pos += 2;
    }
    dst[pos] = '\0';
}

} // namespace

EuiccLpa::EuiccLpa(SimIso7816 &sim) : _sim(sim) {}

bool EuiccLpa::encodeIccidBcd(const char *iccid, uint8_t out[10]) {
    if (!iccid || !out) return false;
    memset(out, 0xFF, 10);
    size_t idx = 0;
    for (size_t i = 0; iccid[i] != '\0' && idx < 20; ++i) {
        int d = digitVal(iccid[i]);
        if (d < 0) continue;
        size_t byteIdx = idx / 2;
        if ((idx % 2) == 0) {
            out[byteIdx] = static_cast<uint8_t>((out[byteIdx] & 0xF0) | d);
        } else {
            out[byteIdx] = static_cast<uint8_t>((out[byteIdx] & 0x0F) | (d << 4));
        }
        idx++;
    }
    return idx >= 18;
}

void EuiccLpa::decodeIccidBcd(const uint8_t *in, size_t len, char *out, size_t outMax) {
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 1 < outMax; ++i) {
        uint8_t lo = in[i] & 0x0F;
        uint8_t hi = (in[i] >> 4) & 0x0F;
        if (lo <= 9 && pos + 1 < outMax) out[pos++] = static_cast<char>('0' + lo);
        if (hi <= 9 && pos + 1 < outMax) out[pos++] = static_cast<char>('0' + hi);
    }
    out[pos] = '\0';
}

bool EuiccLpa::parseBerTlv(const uint8_t *buf, size_t len, size_t &pos,
                           uint32_t &tag, const uint8_t *&val, size_t &valLen) {
    if (!buf || pos >= len) return false;
    uint32_t t = buf[pos++];
    if ((t & 0x1F) == 0x1F) {
        if (pos >= len) return false;
        t = (t << 8) | buf[pos++];
        if (t & 0x80) {
            if (pos >= len) return false;
            t = (t << 8) | buf[pos++];
        }
    }

    if (pos >= len) return false;
    uint8_t l0 = buf[pos++];
    size_t vl = 0;
    if ((l0 & 0x80) == 0) {
        vl = l0;
    } else {
        uint8_t numBytes = l0 & 0x7F;
        if (numBytes == 0 || numBytes > 3 || pos + numBytes > len) return false;
        for (uint8_t i = 0; i < numBytes; ++i) {
            vl = (vl << 8) | buf[pos++];
        }
    }
    if (pos + vl > len) return false;

    tag = t;
    val = buf + pos;
    valLen = vl;
    pos += vl;
    return true;
}

bool EuiccLpa::selectIsdR(uint16_t &sw) {
    closeIsdR();

    // 1. Send TERMINAL CAPABILITIES (required by SGP.22 eUICC before ES10x STORE DATA).
    static const uint8_t kTermCap[] = {
        0x80, 0xAA, 0x00, 0x00, 0x0A,
        0xA9, 0x08, 0x81, 0x00, 0x82, 0x01, 0x01, 0x83, 0x01, 0x07
    };
    uint8_t tmp[128] = {0};
    size_t tmpLen = 0;
    uint16_t tcSw = 0;
    _sim.transceiveApdu(kTermCap, sizeof(kTermCap), tmp, sizeof(tmp), tmpLen, tcSw);

    // 2. Open a logical channel (MANAGE CHANNEL OPEN: 00 70 00 00 01).
    static const uint8_t kOpenCh[] = {0x00, 0x70, 0x00, 0x00, 0x01};
    uint8_t chResp[8] = {0};
    size_t chLen = 0;
    uint8_t ch = 0;
    if (_sim.transceiveApdu(kOpenCh, sizeof(kOpenCh), chResp, sizeof(chResp), chLen, sw) &&
        sw == 0x9000 && chLen >= 1) {
        ch = chResp[0] & 0x03;
    } else {
        ch = 0;
    }

    // 3. SELECT ISD-R on the opened channel (P2=0x04 returns FCI).
    uint8_t cmd[5 + sizeof(kIsdRAid)];
    cmd[0] = ch;
    cmd[1] = 0xA4;
    cmd[2] = 0x04;
    cmd[3] = 0x04;
    cmd[4] = sizeof(kIsdRAid);
    memcpy(cmd + 5, kIsdRAid, sizeof(kIsdRAid));

    tmpLen = 0;
    if (_sim.transceiveApdu(cmd, sizeof(cmd), nullptr, 0, tmpLen, sw) && sw == 0x9000) {
        _channel = ch;
        return true;
    }

    // Cleanup logical channel if SELECT failed.
    if (ch != 0) {
        uint8_t closeCmd[5] = {0x00, 0x70, 0x80, ch, 0x00};
        uint16_t cSw = 0;
        _sim.transceiveApdu(closeCmd, sizeof(closeCmd), tmp, sizeof(tmp), tmpLen, cSw);
    }
    _channel = 0;
    return false;
}

void EuiccLpa::closeIsdR() {
    if (_channel == 0) return;
    uint8_t closeCmd[5] = {0x00, 0x70, 0x80, _channel, 0x00};
    uint8_t tmp[16] = {0};
    size_t tmpLen = 0;
    uint16_t sw = 0;
    _sim.transceiveApdu(closeCmd, sizeof(closeCmd), tmp, sizeof(tmp), tmpLen, sw);
    _channel = 0;
}

bool EuiccLpa::es10StoreData(const uint8_t *cmd, size_t cmdLen,
                             uint8_t *resp, size_t respMax, size_t &respLen,
                             uint16_t &sw) {
    respLen = 0;
    sw = 0;
    if (!cmd || cmdLen == 0 || cmdLen > 240) return false;

    uint8_t apdu[5 + 240];
    apdu[0] = static_cast<uint8_t>(0x80 | (_channel & 0x0F)); // CLA with logical channel
    apdu[1] = 0xE2; // INS STORE DATA
    apdu[2] = 0x91; // P1: last block, BER-TLV
    apdu[3] = 0x00; // P2: block number 0
    apdu[4] = static_cast<uint8_t>(cmdLen);
    memcpy(apdu + 5, cmd, cmdLen);

    return _sim.transceiveApdu(apdu, 5 + cmdLen, resp, respMax, respLen, sw);
}

bool EuiccLpa::getEid(char *out, size_t outMax) {
    if (!out || outMax < 33) return false;
    out[0] = '\0';

    // GetEuiccDataRequest: BF 3E 03 5C 01 5A
    static const uint8_t kReq[] = {0xBF, 0x3E, 0x03, 0x5C, 0x01, 0x5A};
    uint8_t resp[128];
    size_t respLen = 0;
    uint16_t sw = 0;
    if (!es10StoreData(kReq, sizeof(kReq), resp, sizeof(resp), respLen, sw) || sw != 0x9000) {
        return false;
    }

    size_t pos = 0;
    uint32_t tag = 0;
    const uint8_t *outerVal = nullptr;
    size_t outerLen = 0;
    if (!parseBerTlv(resp, respLen, pos, tag, outerVal, outerLen) || tag != 0xBF3E) {
        return false;
    }

    size_t innerPos = 0;
    while (innerPos < outerLen) {
        uint32_t it = 0;
        const uint8_t *iv = nullptr;
        size_t ivl = 0;
        if (!parseBerTlv(outerVal, outerLen, innerPos, it, iv, ivl)) break;
        if (it == 0x5A) {
            bytesToHex(iv, ivl, out, outMax);
            return true;
        }
    }
    return false;
}

void EuiccLpa::parseProfileEntry(const uint8_t *data, size_t len, EuiccProfile &p) {
    p = EuiccProfile{};
    size_t pos = 0;
    while (pos < len) {
        uint32_t tag = 0;
        const uint8_t *val = nullptr;
        size_t valLen = 0;
        if (!parseBerTlv(data, len, pos, tag, val, valLen)) break;

        switch (tag) {
            case 0x5A:
                decodeIccidBcd(val, valLen, p.iccid, sizeof(p.iccid));
                break;
            case 0x4F:
                bytesToHex(val, valLen, p.isdpAid, sizeof(p.isdpAid));
                break;
            case 0x9F70:
                if (valLen >= 1) p.enabled = (val[0] == 0x01);
                break;
            case 0x90:
                copyAsciiClean(val, valLen, p.nickname, sizeof(p.nickname));
                break;
            case 0x91:
                copyAsciiClean(val, valLen, p.provider, sizeof(p.provider));
                break;
            case 0x92:
                copyAsciiClean(val, valLen, p.name, sizeof(p.name));
                break;
            case 0x95:
                if (valLen >= 1) p.profileClass = val[0];
                break;
            default:
                break;
        }
    }
}

bool EuiccLpa::getProfilesInfo(EuiccInfo &info) {
    info.profileCount = 0;
    // GetProfilesInfoRequest: BF 2D 00 (returns all standard profile metadata)
    static const uint8_t kReq[] = {0xBF, 0x2D, 0x00};
    // Allocate a generous buffer in heap/PSRAM to hold multiple profiles.
    const size_t kBufSize = 4096;
    uint8_t *resp = static_cast<uint8_t *>(malloc(kBufSize));
    if (!resp) {
        snprintf(info.lastError, sizeof(info.lastError), "Out of memory");
        return false;
    }

    size_t respLen = 0;
    uint16_t sw = 0;
    bool ok = es10StoreData(kReq, sizeof(kReq), resp, kBufSize, respLen, sw);
    if (!ok || sw != 0x9000) {
        if (!ok && (sw >> 8) == 0x61) {
            snprintf(info.lastError, sizeof(info.lastError),
                     "GetProfilesInfo: incomplete GET RESPONSE SW=%04X (%u bytes)", sw,
                     static_cast<unsigned>(respLen));
        } else {
            snprintf(info.lastError, sizeof(info.lastError), "GetProfilesInfo failed SW=%04X (%u bytes)",
                     sw, static_cast<unsigned>(respLen));
        }
        free(resp);
        return false;
    }

    size_t pos = 0;
    uint32_t tag = 0;
    const uint8_t *outerVal = nullptr;
    size_t outerLen = 0;
    if (!parseBerTlv(resp, respLen, pos, tag, outerVal, outerLen) || tag != 0xBF2D) {
        snprintf(info.lastError, sizeof(info.lastError), "Unexpected TLV tag=%lX",
                 static_cast<unsigned long>(tag));
        free(resp);
        return false;
    }

    size_t innerPos = 0;
    while (innerPos < outerLen) {
        uint32_t innerTag = 0;
        const uint8_t *innerVal = nullptr;
        size_t innerLen = 0;
        if (!parseBerTlv(outerVal, outerLen, innerPos, innerTag, innerVal, innerLen)) break;

        if (innerTag == 0xA0) {
            size_t listPos = 0;
            while (listPos < innerLen && info.profileCount < EUICC_MAX_PROFILES) {
                uint32_t entryTag = 0;
                const uint8_t *entryVal = nullptr;
                size_t entryLen = 0;
                if (!parseBerTlv(innerVal, innerLen, listPos, entryTag, entryVal, entryLen)) break;
                if (entryTag == 0xE3) {
                    parseProfileEntry(entryVal, entryLen, info.profiles[info.profileCount++]);
                }
            }
        }
    }

    free(resp);
    return true;
}

bool EuiccLpa::refresh(EuiccInfo &info) {
    info = EuiccInfo{};
    uint16_t sw = 0;
    if (!selectIsdR(sw)) {
        snprintf(info.lastError, sizeof(info.lastError), "SELECT ISD-R failed SW=%04X", sw);
        return false;
    }
    info.isdROk = true;

    // Try reading GetEUICCInfo1 (BF 20 00) for spec version (optional).
    static const uint8_t kInfo1Req[] = {0xBF, 0x20, 0x00};
    uint8_t infoResp[128];
    size_t infoLen = 0;
    if (es10StoreData(kInfo1Req, sizeof(kInfo1Req), infoResp, sizeof(infoResp), infoLen, sw) && sw == 0x9000) {
        size_t p = 0;
        uint32_t t = 0;
        const uint8_t *v = nullptr;
        size_t vl = 0;
        if (parseBerTlv(infoResp, infoLen, p, t, v, vl) && t == 0xBF20) {
            size_t ip = 0;
            while (ip < vl) {
                uint32_t it = 0;
                const uint8_t *iv = nullptr;
                size_t ivl = 0;
                if (!parseBerTlv(v, vl, ip, it, iv, ivl)) break;
                if (it == 0x82 && ivl >= 3) {
                    snprintf(info.specVersion, sizeof(info.specVersion), "%u.%u.%u", iv[0], iv[1], iv[2]);
                }
            }
        }
    }

    getEid(info.eid, sizeof(info.eid));
    bool ok = getProfilesInfo(info);
    closeIsdR();
    return ok;
}

bool EuiccLpa::parseResultCode(const uint8_t *resp, size_t respLen, uint32_t outerTag, uint8_t &resultCode) {
    resultCode = 0xFF;
    size_t pos = 0;
    uint32_t tag = 0;
    const uint8_t *val = nullptr;
    size_t valLen = 0;
    if (!parseBerTlv(resp, respLen, pos, tag, val, valLen) || tag != outerTag) {
        return false;
    }
    size_t innerPos = 0;
    while (innerPos < valLen) {
        uint32_t it = 0;
        const uint8_t *iv = nullptr;
        size_t ivl = 0;
        if (!parseBerTlv(val, valLen, innerPos, it, iv, ivl)) break;
        if (it == 0x80 && ivl >= 1) {
            resultCode = iv[0];
            return true;
        }
    }
    return false;
}

bool EuiccLpa::enableProfile(const char *iccid, uint8_t &resultCode, char *errOut, size_t errMax) {
    resultCode = 0xFF;
    uint8_t bcd[10];
    if (!encodeIccidBcd(iccid, bcd)) {
        if (errOut) snprintf(errOut, errMax, "Invalid ICCID");
        return false;
    }
    uint16_t sw = 0;
    if (!selectIsdR(sw)) {
        if (errOut) snprintf(errOut, errMax, "SELECT ISD-R SW=%04X", sw);
        return false;
    }

    // EnableProfileRequest: BF 31 11 A0 0C 5A 0A <10-byte ICCID> 81 01 01
    uint8_t req[20];
    size_t p = 0;
    req[p++] = 0xBF; req[p++] = 0x31; req[p++] = 0x11;
    req[p++] = 0xA0; req[p++] = 0x0C;
    req[p++] = 0x5A; req[p++] = 0x0A;
    memcpy(req + p, bcd, 10); p += 10;
    req[p++] = 0x81; req[p++] = 0x01; req[p++] = 0x01; // refreshFlag = true

    uint8_t resp[64];
    size_t respLen = 0;
    if (!es10StoreData(req, p, resp, sizeof(resp), respLen, sw) || sw != 0x9000) {
        if (errOut) snprintf(errOut, errMax, "STORE DATA SW=%04X", sw);
        return false;
    }
    parseResultCode(resp, respLen, 0xBF31, resultCode);
    if (resultCode != 0 && errOut) {
        snprintf(errOut, errMax, "enableResult=%u", resultCode);
    }
    return resultCode == 0;
}

bool EuiccLpa::disableProfile(const char *iccid, uint8_t &resultCode, char *errOut, size_t errMax) {
    resultCode = 0xFF;
    uint8_t bcd[10];
    if (!encodeIccidBcd(iccid, bcd)) {
        if (errOut) snprintf(errOut, errMax, "Invalid ICCID");
        return false;
    }
    uint16_t sw = 0;
    if (!selectIsdR(sw)) {
        if (errOut) snprintf(errOut, errMax, "SELECT ISD-R SW=%04X", sw);
        return false;
    }

    // DisableProfileRequest: BF 32 11 A0 0C 5A 0A <10-byte ICCID> 81 01 01
    uint8_t req[20];
    size_t p = 0;
    req[p++] = 0xBF; req[p++] = 0x32; req[p++] = 0x11;
    req[p++] = 0xA0; req[p++] = 0x0C;
    req[p++] = 0x5A; req[p++] = 0x0A;
    memcpy(req + p, bcd, 10); p += 10;
    req[p++] = 0x81; req[p++] = 0x01; req[p++] = 0x01;

    uint8_t resp[64];
    size_t respLen = 0;
    if (!es10StoreData(req, p, resp, sizeof(resp), respLen, sw) || sw != 0x9000) {
        if (errOut) snprintf(errOut, errMax, "STORE DATA SW=%04X", sw);
        return false;
    }
    parseResultCode(resp, respLen, 0xBF32, resultCode);
    if (resultCode != 0 && errOut) {
        snprintf(errOut, errMax, "disableResult=%u", resultCode);
    }
    return resultCode == 0;
}

bool EuiccLpa::deleteProfile(const char *iccid, uint8_t &resultCode, char *errOut, size_t errMax) {
    resultCode = 0xFF;
    uint8_t bcd[10];
    if (!encodeIccidBcd(iccid, bcd)) {
        if (errOut) snprintf(errOut, errMax, "Invalid ICCID");
        return false;
    }
    uint16_t sw = 0;
    if (!selectIsdR(sw)) {
        if (errOut) snprintf(errOut, errMax, "SELECT ISD-R SW=%04X", sw);
        return false;
    }

    // DeleteProfileRequest: BF 33 0C 5A 0A <10-byte ICCID>
    uint8_t req[15];
    size_t p = 0;
    req[p++] = 0xBF; req[p++] = 0x33; req[p++] = 0x0C;
    req[p++] = 0x5A; req[p++] = 0x0A;
    memcpy(req + p, bcd, 10); p += 10;

    uint8_t resp[64];
    size_t respLen = 0;
    if (!es10StoreData(req, p, resp, sizeof(resp), respLen, sw) || sw != 0x9000) {
        if (errOut) snprintf(errOut, errMax, "STORE DATA SW=%04X", sw);
        return false;
    }
    parseResultCode(resp, respLen, 0xBF33, resultCode);
    if (resultCode != 0 && errOut) {
        snprintf(errOut, errMax, "deleteResult=%u", resultCode);
    }
    return resultCode == 0;
}

bool EuiccLpa::setNickname(const char *iccid, const char *nickname,
                           uint8_t &resultCode, char *errOut, size_t errMax) {
    resultCode = 0xFF;
    uint8_t bcd[10];
    if (!encodeIccidBcd(iccid, bcd)) {
        if (errOut) snprintf(errOut, errMax, "Invalid ICCID");
        return false;
    }
    const size_t nLen = nickname ? strlen(nickname) : 0;
    if (nLen > 64) {
        if (errOut) snprintf(errOut, errMax, "Nickname too long (max 64)");
        return false;
    }
    uint16_t sw = 0;
    if (!selectIsdR(sw)) {
        if (errOut) snprintf(errOut, errMax, "SELECT ISD-R SW=%04X", sw);
        return false;
    }

    // SetNicknameRequest: BF 29 <len> 5A 0A <10-byte ICCID> 90 <nLen> <utf8>
    uint8_t req[84];
    size_t p = 0;
    req[p++] = 0xBF; req[p++] = 0x29;
    req[p++] = static_cast<uint8_t>(12 + 2 + nLen);
    req[p++] = 0x5A; req[p++] = 0x0A;
    memcpy(req + p, bcd, 10); p += 10;
    req[p++] = 0x90; req[p++] = static_cast<uint8_t>(nLen);
    if (nLen > 0) {
        memcpy(req + p, nickname, nLen);
        p += nLen;
    }

    uint8_t resp[64];
    size_t respLen = 0;
    if (!es10StoreData(req, p, resp, sizeof(resp), respLen, sw) || sw != 0x9000) {
        if (errOut) snprintf(errOut, errMax, "STORE DATA SW=%04X", sw);
        return false;
    }
    parseResultCode(resp, respLen, 0xBF29, resultCode);
    if (resultCode != 0 && errOut) {
        snprintf(errOut, errMax, "nicknameResult=%u", resultCode);
    }
    return resultCode == 0;
}
