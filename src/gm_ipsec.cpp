#include "gm_ipsec.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "esp_system.h"
#include "mbedtls/aes.h"
#include "swu_ike.h"

namespace {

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

inline uint16_t getBe16(const uint8_t *p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

inline uint32_t getBe32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint16_t ipChecksum(const uint8_t *hdr, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += static_cast<uint32_t>((hdr[i] << 8) | hdr[i + 1]);
    }
    if (len & 1) sum += static_cast<uint32_t>(hdr[len - 1] << 8);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

bool extractParamVal(const char *hdr, const char *key, char *out, size_t outMax) {
    if (!hdr || !key || !out || outMax == 0) return false;
    out[0] = '\0';
    size_t kLen = strlen(key);
    const char *p = hdr;
    while (*p) {
        if (strncasecmp(p, key, kLen) == 0 && p[kLen] == '=') {
            const char *prev = (p == hdr) ? ";" : (p - 1);
            if (*prev == ';' || *prev == ' ' || *prev == '\t' || *prev == ',') {
                p += kLen + 1;
                size_t pos = 0;
                while (*p && *p != ';' && *p != ',' && *p != ' ' && *p != '\r' && *p != '\n' && pos + 1 < outMax) {
                    out[pos++] = *p++;
                }
                out[pos] = '\0';
                return pos > 0;
            }
        }
        p++;
    }
    return false;
}

} // namespace

bool GmIpsecSa::parseSecurityServer(const char *hdr) {
    if (!hdr || !hdr[0]) return false;
    // Choose the first ipsec-3gpp entry in the Security-Server header.
    const char *entry = strcasestr(hdr, "ipsec-3gpp");
    if (!entry) return false;
    char endBuf[256];
    const char *comma = strchr(entry, ',');
    size_t eLen = comma ? static_cast<size_t>(comma - entry) : strlen(entry);
    if (eLen >= sizeof(endBuf)) eLen = sizeof(endBuf) - 1;
    memcpy(endBuf, entry, eLen);
    endBuf[eLen] = '\0';

    char val[32];
    if (extractParamVal(endBuf, "spi-c", val, sizeof(val))) pcscfSpiC = static_cast<uint32_t>(strtoul(val, nullptr, 10));
    if (extractParamVal(endBuf, "spi-s", val, sizeof(val))) pcscfSpiS = static_cast<uint32_t>(strtoul(val, nullptr, 10));
    if (extractParamVal(endBuf, "port-c", val, sizeof(val))) pcscfPortC = static_cast<uint16_t>(strtoul(val, nullptr, 10));
    if (extractParamVal(endBuf, "port-s", val, sizeof(val))) pcscfPortS = static_cast<uint16_t>(strtoul(val, nullptr, 10));
    if (extractParamVal(endBuf, "ealg", val, sizeof(val))) {
        useAesCbc = (strcasecmp(val, "null") != 0);
    } else {
        useAesCbc = false;
    }
    return (pcscfSpiS != 0 && pcscfPortS != 0);
}

void GmIpsecSa::setKeys(const uint8_t ckIn[16], const uint8_t ikIn[16]) {
    memcpy(ck, ckIn, 16);
    memcpy(ik, ikIn, 16);
    seqOut = 1;
    active = true;
}

size_t GmIpsecSa::wrapL4(const IPAddress &srcIp, const IPAddress &dstIp, uint8_t proto, uint32_t dstSpi,
                         const uint8_t *l4, size_t l4Len, uint8_t *outIpPkt, size_t outMax) {
    if (!active || !l4 || l4Len == 0 || !outIpPkt) return 0;

    static uint8_t plain[1500];
    if (l4Len + 2 + 16 > sizeof(plain)) return 0;
    memcpy(plain, l4, l4Len);

    const size_t blockSize = useAesCbc ? 16 : 4;
    const size_t rem = (l4Len + 2) % blockSize;
    const size_t padLen = (rem == 0) ? 0 : (blockSize - rem);
    for (size_t i = 0; i < padLen; ++i) plain[l4Len + i] = static_cast<uint8_t>(i + 1);
    plain[l4Len + padLen] = static_cast<uint8_t>(padLen);
    plain[l4Len + padLen + 1] = proto;
    const size_t encLen = l4Len + padLen + 2;

    const size_t ivLen = useAesCbc ? 16 : 0;
    const size_t icvLen = 12; // HMAC-SHA-1-96
    const size_t espLen = 8 + ivLen + encLen + icvLen;
    const size_t totalIpLen = 20 + espLen;
    if (totalIpLen > outMax) return 0;

    memset(outIpPkt, 0, 20);
    outIpPkt[0] = 0x45;
    putBe16(outIpPkt + 2, static_cast<uint16_t>(totalIpLen));
    putBe16(outIpPkt + 4, ipId++);
    outIpPkt[8] = 64;
    outIpPkt[9] = 50; // IPPROTO_ESP
    outIpPkt[12] = srcIp[0]; outIpPkt[13] = srcIp[1]; outIpPkt[14] = srcIp[2]; outIpPkt[15] = srcIp[3];
    outIpPkt[16] = dstIp[0]; outIpPkt[17] = dstIp[1]; outIpPkt[18] = dstIp[2]; outIpPkt[19] = dstIp[3];
    putBe16(outIpPkt + 10, ipChecksum(outIpPkt, 20));

    uint8_t *esp = outIpPkt + 20;
    putBe32(esp + 0, dstSpi);
    putBe32(esp + 4, seqOut++);

    if (useAesCbc) {
        uint8_t iv[16];
        for (size_t i = 0; i < 4; ++i) putBe32(iv + i * 4, esp_random());
        memcpy(esp + 8, iv, 16);
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, ck, 128);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, encLen, iv, plain, esp + 8 + 16);
        mbedtls_aes_free(&aes);
    } else {
        memcpy(esp + 8, plain, encLen);
    }

    uint8_t mac[20];
    if (!SwuIkeClient::hmacSha1(ik, 16, esp, 8 + ivLen + encLen, mac)) return 0;
    memcpy(esp + 8 + ivLen + encLen, mac, icvLen);
    return totalIpLen;
}

size_t GmIpsecSa::wrapUdp(const IPAddress &srcIp, const IPAddress &dstIp,
                          uint16_t srcPort, uint16_t dstPort, uint32_t dstSpi,
                          const uint8_t *udpPayload, size_t payloadLen,
                          uint8_t *outIpPkt, size_t outMax) {
    if (!udpPayload || payloadLen == 0) return 0;
    static uint8_t udp[1440];
    const size_t udpLen = 8 + payloadLen;
    if (udpLen > sizeof(udp)) return 0;
    putBe16(udp + 0, srcPort);
    putBe16(udp + 2, dstPort);
    putBe16(udp + 4, static_cast<uint16_t>(udpLen));
    putBe16(udp + 6, 0);
    memcpy(udp + 8, udpPayload, payloadLen);
    return wrapL4(srcIp, dstIp, 17, dstSpi, udp, udpLen, outIpPkt, outMax);
}

bool GmIpsecSa::unwrapL4(const uint8_t *ipPkt, size_t ipLen, uint8_t &protoOut,
                         uint8_t *l4Out, size_t l4Max, size_t &l4LenOut) const {
    lastFail = 0;
    lastEnc = 0;
    lastNext = 0;
    lastSpi = 0;
    if (!active || !ipPkt || ipLen < 20 + 8 + 12) { lastFail = 1; return false; }
    if ((ipPkt[0] >> 4) != 4 || ipPkt[9] != 50) { lastFail = 1; return false; }
    size_t ihl = static_cast<size_t>(ipPkt[0] & 0x0F) * 4;
    if (ihl < 20 || ihl + 20 > ipLen) { lastFail = 1; return false; }

    const uint8_t *esp = ipPkt + ihl;
    const size_t espLen = ipLen - ihl;
    const size_t icvLen = 12;
    const size_t ivLen = useAesCbc ? 16 : 0;
    if (espLen < 8 + ivLen + 2 + icvLen) { lastFail = 1; return false; }

    uint32_t spi = getBe32(esp);
    lastSpi = spi;
    if (spi != ueSpiC && spi != ueSpiS) { lastFail = 2; return false; }

    const size_t authLen = espLen - icvLen;
    uint8_t mac[20];
    if (!SwuIkeClient::hmacSha1(ik, 16, esp, authLen, mac)) return false;
    if (memcmp(mac, esp + authLen, icvLen) != 0) { lastFail = 3; return false; }

    const size_t encLen = authLen - 8 - ivLen;
    lastEnc = static_cast<uint16_t>(encLen);
    static uint8_t plain[1900];
    if (encLen > sizeof(plain) || encLen < 2) { lastFail = 5; return false; }

    if (useAesCbc) {
        if ((encLen % 16) != 0) { lastFail = 4; return false; }
        uint8_t iv[16];
        memcpy(iv, esp + 8, 16);
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_dec(&aes, ck, 128);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, encLen, iv, esp + 8 + 16, plain);
        mbedtls_aes_free(&aes);
    } else {
        memcpy(plain, esp + 8, encLen);
    }

    uint8_t nextHdr = plain[encLen - 1];
    uint8_t padLen = plain[encLen - 2];
    lastNext = nextHdr;
    if (static_cast<size_t>(padLen) + 2 > encLen) { lastFail = 6; return false; }
    const size_t l4Len = encLen - padLen - 2;
    if (l4Len > l4Max) { lastFail = 5; return false; }
    memcpy(l4Out, plain, l4Len);
    l4LenOut = l4Len;
    protoOut = nextHdr;
    return true;
}

bool GmIpsecSa::unwrapUdp(const uint8_t *ipPkt, size_t ipLen,
                          uint16_t &srcPortOut, uint16_t &dstPortOut,
                          uint8_t *payloadOut, size_t payloadMax, size_t &payloadLenOut) const {
    static uint8_t l4[1900];
    uint8_t proto = 0;
    size_t l4Len = 0;
    if (!unwrapL4(ipPkt, ipLen, proto, l4, sizeof(l4), l4Len)) return false;
    if (proto != 17 || l4Len < 8) { lastFail = 6; return false; }
    srcPortOut = getBe16(l4 + 0);
    dstPortOut = getBe16(l4 + 2);
    uint16_t udpLen = getBe16(l4 + 4);
    if (udpLen < 8 || udpLen > l4Len) { lastFail = 7; return false; }
    size_t pLen = udpLen - 8;
    if (pLen > payloadMax) { lastFail = 5; return false; }
    memcpy(payloadOut, l4 + 8, pLen);
    payloadLenOut = pLen;
    return true;
}
