#include "sms_tpdu.h"

#include <stdio.h>
#include <string.h>

namespace {

// Basic GSM 03.38 default 7-bit alphabet mapped to Unicode code points.
static const uint16_t kGsm7Default[128] = {
    '@',  0x00A3, '$',  0x00A5, 0x00E8, 0x00E9, 0x00F9, 0x00EC,
    0x00F2, 0x00C7, '\n', 0x00D8, 0x00F8, '\r', 0x00C5, 0x00E5,
    0x0394, '_',  0x03A6, 0x0393, 0x039B, 0x03A9, 0x03A0, 0x03A8,
    0x03A3, 0x0398, 0x039E, 0x001B, 0x00C6, 0x00E6, 0x00DF, 0x00C9,
    ' ',  '!',  '"',  '#',  0x00A4, '%',  '&',  '\'',
    '(',  ')',  '*',  '+',  ',',  '-',  '.',  '/',
    '0',  '1',  '2',  '3',  '4',  '5',  '6',  '7',
    '8',  '9',  ':',  ';',  '<',  '=',  '>',  '?',
    0x00A1, 'A', 'B', 'C', 'D', 'E', 'F', 'G',
    'H',  'I',  'J',  'K',  'L',  'M',  'N',  'O',
    'P',  'Q',  'R',  'S',  'T',  'U',  'V',  'W',
    'X',  'Y',  'Z',  0x00C4, 0x00D6, 0x00D1, 0x00DC, 0x00A7,
    0x00BF, 'a', 'b', 'c', 'd', 'e', 'f', 'g',
    'h',  'i',  'j',  'k',  'l',  'm',  'n',  'o',
    'p',  'q',  'r',  's',  't',  'u',  'v',  'w',
    'x',  'y',  'z',  0x00E4, 0x00F6, 0x00F1, 0x00FC, 0x00E0
};

uint16_t gsm7ExtToUnicode(uint8_t septet) {
    switch (septet) {
        case 0x0A: return 0x000C; // form feed
        case 0x14: return '^';
        case 0x28: return '{';
        case 0x29: return '}';
        case 0x2F: return '\\';
        case 0x3C: return '[';
        case 0x3D: return '~';
        case 0x3E: return ']';
        case 0x40: return '|';
        case 0x65: return 0x20AC; // €
        default:   return ' ';
    }
}

bool appendUtf8(uint32_t cp, char *out, size_t outMax, size_t &pos) {
    if (cp <= 0x7F) {
        if (pos + 2 > outMax) return false;
        out[pos++] = static_cast<char>(cp);
    } else if (cp <= 0x7FF) {
        if (pos + 3 > outMax) return false;
        out[pos++] = static_cast<char>(0xC0 | (cp >> 6));
        out[pos++] = static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp <= 0xFFFF) {
        if (pos + 4 > outMax) return false;
        out[pos++] = static_cast<char>(0xE0 | (cp >> 12));
        out[pos++] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out[pos++] = static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        if (pos + 5 > outMax) return false;
        out[pos++] = static_cast<char>(0xF0 | (cp >> 18));
        out[pos++] = static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out[pos++] = static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out[pos++] = static_cast<char>(0x80 | (cp & 0x3F));
    }
    out[pos] = '\0';
    return true;
}

bool nextUtf8CodePoint(const char *s, size_t &idx, uint32_t &cp) {
    const uint8_t c0 = static_cast<uint8_t>(s[idx]);
    if (c0 == 0) return false;
    if (c0 < 0x80) {
        cp = c0;
        idx += 1;
        return true;
    }
    if ((c0 & 0xE0) == 0xC0) {
        const uint8_t c1 = static_cast<uint8_t>(s[idx + 1]);
        if ((c1 & 0xC0) != 0x80) return false;
        cp = ((c0 & 0x1FU) << 6) | (c1 & 0x3FU);
        idx += 2;
        return true;
    }
    if ((c0 & 0xF0) == 0xE0) {
        const uint8_t c1 = static_cast<uint8_t>(s[idx + 1]);
        const uint8_t c2 = static_cast<uint8_t>(s[idx + 2]);
        if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return false;
        cp = ((c0 & 0x0FU) << 12) | ((c1 & 0x3FU) << 6) | (c2 & 0x3FU);
        idx += 3;
        return true;
    }
    if ((c0 & 0xF8) == 0xF0) {
        const uint8_t c1 = static_cast<uint8_t>(s[idx + 1]);
        const uint8_t c2 = static_cast<uint8_t>(s[idx + 2]);
        const uint8_t c3 = static_cast<uint8_t>(s[idx + 3]);
        if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return false;
        cp = ((c0 & 0x07U) << 18) | ((c1 & 0x3FU) << 12) | ((c2 & 0x3FU) << 6) | (c3 & 0x3FU);
        idx += 4;
        return true;
    }
    return false;
}

char gsmDigitChar(uint8_t nibble) {
    if (nibble <= 9) return static_cast<char>('0' + nibble);
    if (nibble == 0x0A) return '*';
    if (nibble == 0x0B) return '#';
    return '\0';
}

uint8_t charToGsmDigit(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c == '*') return 0x0A;
    if (c == '#') return 0x0B;
    return 0x0F;
}

void decodeBcdAddress(const uint8_t *in, size_t byteLen, uint8_t tonNpi, bool maxDigitsKnown,
                      size_t maxDigits, char *out, size_t outMax) {
    size_t pos = 0;
    const uint8_t ton = (tonNpi >> 4) & 0x07;
    if (ton == 1 && pos + 2 < outMax) {
        out[pos++] = '+';
    }
    size_t decoded = 0;
    for (size_t i = 0; i < byteLen && pos + 1 < outMax; ++i) {
        uint8_t lo = in[i] & 0x0F;
        uint8_t hi = (in[i] >> 4) & 0x0F;
        if (lo != 0x0F && (!maxDigitsKnown || decoded < maxDigits)) {
            char c = gsmDigitChar(lo);
            if (c) out[pos++] = c;
            decoded++;
        }
        if (hi != 0x0F && (!maxDigitsKnown || decoded < maxDigits) && pos + 1 < outMax) {
            char c = gsmDigitChar(hi);
            if (c) out[pos++] = c;
            decoded++;
        }
    }
    out[pos] = '\0';
}

size_t encodePhoneAddress(const char *number, bool lenIsDigits,
                          uint8_t *out, size_t outMax) {
    if (!number || !out || outMax < 2) return 0;
    bool intl = (number[0] == '+');
    const char *p = intl ? (number + 1) : number;
    if (!intl && number[0] == '0' && number[1] == '0') {
        intl = true;
        p = number + 2;
    }
    uint8_t digits[24];
    size_t dLen = 0;
    while (*p && dLen < sizeof(digits)) {
        uint8_t d = charToGsmDigit(*p++);
        if (d != 0x0F) digits[dLen++] = d;
    }
    size_t bcdBytes = (dLen + 1) / 2;
    if (2 + bcdBytes > outMax) return 0;

    out[0] = lenIsDigits ? static_cast<uint8_t>(dLen) : static_cast<uint8_t>(1 + bcdBytes);
    out[1] = intl ? 0x91 : 0x81;
    for (size_t i = 0; i < bcdBytes; ++i) {
        uint8_t lo = digits[i * 2];
        uint8_t hi = (i * 2 + 1 < dLen) ? digits[i * 2 + 1] : 0x0F;
        out[2 + i] = static_cast<uint8_t>(lo | (hi << 4));
    }
    return 2 + bcdBytes;
}

uint8_t swapBcd(uint8_t v) {
    return static_cast<uint8_t>((v & 0x0F) * 10 + ((v >> 4) & 0x0F));
}

bool findGsm7Septet(uint32_t cp, uint8_t &septet, bool &isExt) {
    isExt = false;
    for (uint8_t i = 0; i < 128; ++i) {
        if (i == 0x1B) continue;
        if (kGsm7Default[i] == cp) {
            septet = i;
            return true;
        }
    }
    isExt = true;
    switch (cp) {
        case 0x000C: septet = 0x0A; return true;
        case '^':    septet = 0x14; return true;
        case '{':    septet = 0x28; return true;
        case '}':    septet = 0x29; return true;
        case '\\':   septet = 0x2F; return true;
        case '[':    septet = 0x3C; return true;
        case '~':    septet = 0x3D; return true;
        case ']':    septet = 0x3E; return true;
        case '|':    septet = 0x40; return true;
        case 0x20AC: septet = 0x65; return true;
        default:     return false;
    }
}

} // namespace

namespace SmsTpdu {

bool decodeGsm7(const uint8_t *data, size_t byteLen, size_t septetCount, size_t skipSeptets,
                char *outUtf8, size_t outMax) {
    if (!outUtf8 || outMax == 0) return false;
    outUtf8[0] = '\0';
    size_t pos = 0;
    bool escaped = false;

    for (size_t i = skipSeptets; i < septetCount; ++i) {
        size_t bitPos = i * 7;
        size_t byteIdx = bitPos / 8;
        size_t bitOff = bitPos % 8;
        if (byteIdx >= byteLen) break;

        uint16_t raw = data[byteIdx] >> bitOff;
        if (bitOff > 1 && (byteIdx + 1) < byteLen) {
            raw |= static_cast<uint16_t>(data[byteIdx + 1]) << (8 - bitOff);
        }
        uint8_t s = static_cast<uint8_t>(raw & 0x7F);
        if (escaped) {
            escaped = false;
            if (!appendUtf8(gsm7ExtToUnicode(s), outUtf8, outMax, pos)) return false;
        } else if (s == 0x1B) {
            escaped = true;
        } else {
            if (!appendUtf8(kGsm7Default[s], outUtf8, outMax, pos)) return false;
        }
    }
    outUtf8[pos] = '\0';
    return true;
}

bool encodeGsm7(const char *utf8, uint8_t *outBytes, size_t outMax,
                size_t &outByteLen, size_t &outSeptetCount) {
    outByteLen = 0;
    outSeptetCount = 0;
    if (!utf8 || !outBytes) return false;

    uint8_t septets[160];
    size_t sLen = 0;
    size_t idx = 0;
    uint32_t cp = 0;
    while (nextUtf8CodePoint(utf8, idx, cp)) {
        uint8_t s = 0;
        bool isExt = false;
        if (!findGsm7Septet(cp, s, isExt)) return false;
        if (isExt) {
            if (sLen + 2 > sizeof(septets)) return false;
            septets[sLen++] = 0x1B;
            septets[sLen++] = s;
        } else {
            if (sLen + 1 > sizeof(septets)) return false;
            septets[sLen++] = s;
        }
    }

    size_t neededBytes = (sLen * 7 + 7) / 8;
    if (neededBytes > outMax) return false;
    memset(outBytes, 0, neededBytes);
    for (size_t i = 0; i < sLen; ++i) {
        size_t bitPos = i * 7;
        size_t byteIdx = bitPos / 8;
        size_t bitOff = bitPos % 8;
        outBytes[byteIdx] |= static_cast<uint8_t>(septets[i] << bitOff);
        if (bitOff > 1 && (byteIdx + 1) < neededBytes) {
            outBytes[byteIdx + 1] |= static_cast<uint8_t>(septets[i] >> (8 - bitOff));
        }
    }
    outByteLen = neededBytes;
    outSeptetCount = sLen;
    return true;
}

bool decodeUcs2Be(const uint8_t *data, size_t byteLen, char *outUtf8, size_t outMax) {
    if (!outUtf8 || outMax == 0) return false;
    outUtf8[0] = '\0';
    size_t pos = 0;
    for (size_t i = 0; i + 1 < byteLen; i += 2) {
        uint32_t u1 = (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
        if (u1 >= 0xD800 && u1 <= 0xDBFF && i + 3 < byteLen) {
            uint32_t u2 = (static_cast<uint32_t>(data[i + 2]) << 8) | data[i + 3];
            if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
                i += 2;
                uint32_t cp = 0x10000U + (((u1 - 0xD800U) << 10) | (u2 - 0xDC00U));
                if (!appendUtf8(cp, outUtf8, outMax, pos)) return false;
                continue;
            }
        }
        if (!appendUtf8(u1, outUtf8, outMax, pos)) return false;
    }
    outUtf8[pos] = '\0';
    return true;
}

bool encodeUcs2Be(const char *utf8, uint8_t *outBytes, size_t outMax, size_t &outByteLen) {
    outByteLen = 0;
    if (!utf8 || !outBytes) return false;
    size_t idx = 0;
    uint32_t cp = 0;
    while (nextUtf8CodePoint(utf8, idx, cp)) {
        if (cp <= 0xFFFF) {
            if (outByteLen + 2 > outMax) return false;
            outBytes[outByteLen++] = static_cast<uint8_t>(cp >> 8);
            outBytes[outByteLen++] = static_cast<uint8_t>(cp & 0xFF);
        } else if (cp <= 0x10FFFF) {
            if (outByteLen + 4 > outMax) return false;
            uint32_t v = cp - 0x10000U;
            uint16_t hi = static_cast<uint16_t>(0xD800U + (v >> 10));
            uint16_t lo = static_cast<uint16_t>(0xDC00U + (v & 0x3FFU));
            outBytes[outByteLen++] = static_cast<uint8_t>(hi >> 8);
            outBytes[outByteLen++] = static_cast<uint8_t>(hi & 0xFF);
            outBytes[outByteLen++] = static_cast<uint8_t>(lo >> 8);
            outBytes[outByteLen++] = static_cast<uint8_t>(lo & 0xFF);
        } else {
            return false;
        }
    }
    return true;
}

bool decodeSmsDeliver(const uint8_t *tpdu, size_t tpduLen, DecodedSms &out) {
    if (!tpdu || tpduLen < 12) return false;
    size_t pos = 0;
    uint8_t firstOctet = tpdu[pos++];
    if ((firstOctet & 0x03) != 0) return false; // TP-MTI must identify SMS-DELIVER.
    out.hasUdh = (firstOctet & 0x40) != 0;

    // Originating Address (length in digits).
    uint8_t oaDigits = tpdu[pos++];
    size_t oaBytes = (oaDigits + 1) / 2;
    if (pos + 1 + oaBytes > tpduLen) return false;
    uint8_t oaTonNpi = tpdu[pos++];
    if ((oaTonNpi & 0x70) == 0x50) {
        // Alphanumeric sender (GSM-7 packed).
        size_t septets = (oaBytes * 8) / 7;
        decodeGsm7(tpdu + pos, oaBytes, septets, 0, out.sender, sizeof(out.sender));
    } else {
        decodeBcdAddress(tpdu + pos, oaBytes, oaTonNpi, true, oaDigits,
                         out.sender, sizeof(out.sender));
    }
    pos += oaBytes;

    if (pos + 2 + 7 + 1 > tpduLen) return false;
    pos++; // TP-PID
    out.dcs = tpdu[pos++];

    // TP-SCTS (7 bytes semi-octet YY MM DD HH MM SS TZ)
    uint8_t yy = swapBcd(tpdu[pos++]);
    uint8_t mo = swapBcd(tpdu[pos++]);
    uint8_t dd = swapBcd(tpdu[pos++]);
    uint8_t hh = swapBcd(tpdu[pos++]);
    uint8_t mi = swapBcd(tpdu[pos++]);
    uint8_t ss = swapBcd(tpdu[pos++]);
    pos++; // TZ skipped for compact display
    snprintf(out.timestamp, sizeof(out.timestamp), "20%02u-%02u-%02u %02u:%02u:%02u",
             yy, mo, dd, hh, mi, ss);

    uint8_t udl = tpdu[pos++];
    size_t rem = tpduLen - pos;
    const uint8_t *ud = tpdu + pos;

    // Determine alphabet from DCS bits 3..2 (general data coding).
    uint8_t alphabet = (out.dcs >> 2) & 0x03;
    const size_t userDataBytes = alphabet == 0 ? (static_cast<size_t>(udl) * 7 + 7) / 8 : udl;
    if (userDataBytes > rem || (out.hasUdh && userDataBytes == 0)) return false;
    rem = userDataBytes;
    size_t udhBytes = 0;
    if (out.hasUdh) {
        udhBytes = static_cast<size_t>(ud[0]) + 1;
        if (udhBytes > rem) return false;
    }

    if (alphabet == 0x00) {
        // GSM-7: udl is septet count.
        size_t skipSeptets = (udhBytes > 0) ? ((udhBytes * 8 + 6) / 7) : 0;
        decodeGsm7(ud, rem, udl, skipSeptets, out.text, sizeof(out.text));
    } else if (alphabet == 0x02) {
        // UCS-2: udl is byte count.
        size_t usable = (udl <= rem) ? udl : rem;
        if (udhBytes <= usable) {
            decodeUcs2Be(ud + udhBytes, usable - udhBytes, out.text, sizeof(out.text));
        }
    } else {
        // 8-bit data fallback as hex.
        size_t usable = (udl <= rem) ? udl : rem;
        size_t hexPos = 0;
        for (size_t i = udhBytes; i < usable && hexPos + 3 < sizeof(out.text); ++i) {
            snprintf(out.text + hexPos, sizeof(out.text) - hexPos, "%02X", ud[i]);
            hexPos += 2;
        }
    }

    out.valid = true;
    return true;
}

bool decodeRpDataMt(const uint8_t *rpdu, size_t rpduLen, DecodedSms &out) {
    out = DecodedSms{};
    if (!rpdu || rpduLen < 6) return false;
    uint8_t mti = rpdu[0];
    if (mti != 0x01) return false; // RP-DATA network -> MS

    out.rpMsgRef = rpdu[1];
    size_t pos = 2;

    // RP-Originator Address (SMSC)
    uint8_t origLen = rpdu[pos++];
    if (pos + origLen > rpduLen) return false;
    if (origLen >= 2) {
        decodeBcdAddress(rpdu + pos + 1, origLen - 1, rpdu[pos], false, 0,
                         out.smsc, sizeof(out.smsc));
    }
    pos += origLen;

    // RP-Destination Address (MS, usually length 0)
    if (pos >= rpduLen) return false;
    uint8_t destLen = rpdu[pos++];
    if (pos + destLen > rpduLen) return false;
    pos += destLen;

    // RP-User Data (IE length + TPDU)
    if (pos >= rpduLen) return false;
    uint8_t udLen = rpdu[pos++];
    if (pos + udLen > rpduLen) return false;
    if (!decodeSmsDeliver(rpdu + pos, udLen, out)) return false;

    // The SMS-DELIVER contains the original timestamp, sender, payload and
    // any UDH. RP and SIP references can change when it is delivered again.
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = pos; i < pos + udLen; ++i) {
        hash ^= rpdu[i];
        hash *= 1099511628211ULL;
    }
    out.deliveryFingerprint = hash ? hash : 1;
    return true;
}

bool encodeRpDataMo(uint8_t rpMsgRef, uint8_t tpMsgRef,
                    const char *smsc, const char *destNumber, const char *utf8Text,
                    uint8_t *outRpdu, size_t outMax, size_t &outLen) {
    outLen = 0;
    if (!destNumber || !utf8Text || !outRpdu || outMax < 32) return false;

    uint8_t tpdu[180];
    size_t tpPos = 0;
    tpdu[tpPos++] = 0x01;     // SMS-SUBMIT (no VP)
    tpdu[tpPos++] = tpMsgRef; // TP-MR

    size_t daLen = encodePhoneAddress(destNumber, true, tpdu + tpPos, sizeof(tpdu) - tpPos);
    if (daLen == 0) return false;
    tpPos += daLen;

    tpdu[tpPos++] = 0x00; // TP-PID

    uint8_t encodedBody[140];
    size_t bodyBytes = 0;
    size_t septets = 0;
    if (encodeGsm7(utf8Text, encodedBody, sizeof(encodedBody), bodyBytes, septets)) {
        tpdu[tpPos++] = 0x00; // DCS: GSM-7
        tpdu[tpPos++] = static_cast<uint8_t>(septets);
    } else {
        if (!encodeUcs2Be(utf8Text, encodedBody, sizeof(encodedBody), bodyBytes)) {
            return false;
        }
        tpdu[tpPos++] = 0x08; // DCS: UCS-2
        tpdu[tpPos++] = static_cast<uint8_t>(bodyBytes);
    }

    if (tpPos + bodyBytes > sizeof(tpdu)) return false;
    memcpy(tpdu + tpPos, encodedBody, bodyBytes);
    tpPos += bodyBytes;

    // Wrap into RP-DATA MS -> network (MTI = 0x00).
    size_t rpPos = 0;
    outRpdu[rpPos++] = 0x00;
    outRpdu[rpPos++] = rpMsgRef;
    outRpdu[rpPos++] = 0x00; // RP-Originator Address length = 0

    if (smsc && smsc[0] != '\0') {
        size_t scBytes = encodePhoneAddress(smsc, false, outRpdu + rpPos, outMax - rpPos);
        if (scBytes == 0) return false;
        rpPos += scBytes;
    } else {
        outRpdu[rpPos++] = 0x00; // Empty SMSC (network default)
    }

    if (rpPos + 1 + tpPos > outMax) return false;
    outRpdu[rpPos++] = static_cast<uint8_t>(tpPos);
    memcpy(outRpdu + rpPos, tpdu, tpPos);
    rpPos += tpPos;
    outLen = rpPos;
    return true;
}

size_t buildRpAckMo(uint8_t rpMsgRef, uint8_t out[2]) {
    out[0] = 0x02; // RP-ACK MS -> network
    out[1] = rpMsgRef;
    return 2;
}

} // namespace SmsTpdu
