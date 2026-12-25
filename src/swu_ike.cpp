#include "swu_ike.h"

#include <WiFi.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "esp_system.h"
#include "mbedtls/aes.h"
#include "mbedtls/bignum.h"
#include "mbedtls/md.h"
#include "mbedtls/sha1.h"

namespace {

constexpr uint8_t kIkeMajorMinor = 0x20;
constexpr uint8_t kExchSaInit = 34;
constexpr uint8_t kExchIkeAuth = 35;
constexpr uint8_t kFlagsInitiator = 0x08;

constexpr uint8_t kPayloadNone = 0;
constexpr uint8_t kPayloadSa = 33;
constexpr uint8_t kPayloadKe = 34;
constexpr uint8_t kPayloadIDi = 35;
constexpr uint8_t kPayloadIDr = 36;
constexpr uint8_t kPayloadCert = 37;
constexpr uint8_t kPayloadCertReq = 38;
constexpr uint8_t kPayloadAuth = 39;
constexpr uint8_t kPayloadNonce = 40;
constexpr uint8_t kPayloadNotify = 41;
constexpr uint8_t kPayloadTSi = 44;
constexpr uint8_t kPayloadTSr = 45;
constexpr uint8_t kPayloadSk = 46;
constexpr uint8_t kPayloadCp = 47;
constexpr uint8_t kPayloadEap = 48;

constexpr uint16_t kNotifyNatDetSrc = 16388;
constexpr uint16_t kNotifyNatDetDst = 16389;
constexpr uint16_t kNotifyInitialContact = 16384;
constexpr uint16_t kNotifyEapOnly = 16417;
constexpr uint16_t kNotifyFragmentation = 16430;

constexpr uint8_t kEapCodeRequest = 1;
constexpr uint8_t kEapCodeResponse = 2;
constexpr uint8_t kEapCodeSuccess = 3;
constexpr uint8_t kEapCodeFailure = 4;

constexpr uint8_t kEapTypeAka = 23;
constexpr uint8_t kEapAkaChallenge = 1;
constexpr uint8_t kEapAkaSyncFailure = 4;
constexpr uint8_t kEapAkaIdentity = 5;

constexpr uint8_t kEapAkaAtRand = 1;
constexpr uint8_t kEapAkaAtAutn = 2;
constexpr uint8_t kEapAkaAtRes = 3;
constexpr uint8_t kEapAkaAtAuts = 4;
constexpr uint8_t kEapAkaAtMac = 11;
constexpr uint8_t kEapAkaAtIdentity = 14;

constexpr uint16_t kCfgInternalIp4Addr = 1;
constexpr uint16_t kCfgInternalIp4Dns = 3;
constexpr uint16_t kCfgPcscfIp4Addr = 20; // 3GPP TS 24.302 / RFC 8598 (and shannon-ims payload_cp.go)

// RFC 3526 Group 14 (2048-bit MODP prime).
static const char *kModp2048PrimeHex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

void putBe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

void putBe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

uint16_t getBe16(const uint8_t *p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t getBe32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

// Unpadded SHA-1 compression G(t, c) per FIPS 186-2 / RFC 4187 Annex A.
static uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

static void sha1Dss(const uint8_t in[20], uint8_t out[20]) {
    uint8_t padded[64] = {0};
    memcpy(padded, in, 20);
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = getBe32(padded + i * 4);
    for (int i = 16; i < 80; ++i) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = 0x67452301U;
    uint32_t b = 0xEFCDAB89U;
    uint32_t c = 0x98BADCFEU;
    uint32_t d = 0x10325476U;
    uint32_t e = 0xC3D2E1F0U;
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d);          k = 0x5A827999U; }
        else if (i < 40) { f = b ^ c ^ d;                     k = 0x6ED9EBA1U; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);   k = 0x8F1BBCDCU; }
        else             { f = b ^ c ^ d;                     k = 0xCA62C1D6U; }
        uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = temp;
    }
    putBe32(out + 0,  0x67452301U + a);
    putBe32(out + 4,  0xEFCDAB89U + b);
    putBe32(out + 8,  0x98BADCFEU + c);
    putBe32(out + 12, 0x10325476U + d);
    putBe32(out + 16, 0xC3D2E1F0U + e);
}

static void addMod160(uint8_t x[20], const uint8_t w[20]) {
    uint16_t carry = 1;
    for (int i = 19; i >= 0; --i) {
        uint16_t s = static_cast<uint16_t>(x[i]) + w[i] + carry;
        x[i] = static_cast<uint8_t>(s & 0xFF);
        carry = static_cast<uint16_t>(s >> 8);
    }
}

// FIPS 186-2 PRF for RFC 4187 EAP-AKA key derivation.
void fips186Prf(const uint8_t mk[20], uint8_t *out, size_t outLen) {
    uint8_t xkey[20];
    memcpy(xkey, mk, 20);
    size_t produced = 0;
    while (produced < outLen) {
        uint8_t w[20];
        sha1Dss(xkey, w);
        addMod160(xkey, w);
        size_t chunk = (outLen - produced < 20) ? (outLen - produced) : 20;
        memcpy(out + produced, w, chunk);
        produced += chunk;
    }
}

} // namespace

SwuIkeClient::SwuIkeClient(SimIso7816 &sim) : _sim(sim) {}

const char *SwuIkeClient::stateName() const {
    switch (_state) {
        case SwuState::IDLE:                return "IDLE";
        case SwuState::DNS_RESOLVING:       return "DNS_RESOLVING";
        case SwuState::SA_INIT_SENT:        return "SA_INIT_SENT";
        case SwuState::SA_INIT_OK:          return "SA_INIT_OK";
        case SwuState::IKE_AUTH_WAIT_EAP:   return "IKE_AUTH_WAIT_EAP";
        case SwuState::IKE_AUTH_SEND_RES:   return "IKE_AUTH_SEND_RES";
        case SwuState::IKE_AUTH_SEND_FINAL: return "IKE_AUTH_SEND_FINAL";
        case SwuState::TUNNEL_UP:           return "TUNNEL_UP";
        case SwuState::ERROR:               return "ERROR";
        default:                            return "UNKNOWN";
    }
}

void SwuIkeClient::setError(const char *msg) {
    snprintf(_lastError, sizeof(_lastError), "%s", msg ? msg : "unknown error");
    _state = SwuState::ERROR;
    Serial.printf("[SWu] ERROR: %s\n", _lastError);
}

void SwuIkeClient::setDiag(const char *msg) {
    if (!msg || !msg[0]) return;
    const size_t len = strlen(msg);
    if (!_diagHistoryFull && len + 1 < sizeof(_diagHistory) - _diagHistoryLength) {
        memcpy(_diagHistory + _diagHistoryLength, msg, len);
        _diagHistoryLength += len;
        _diagHistory[_diagHistoryLength++] = '\n';
        _diagHistory[_diagHistoryLength] = '\0';
    } else {
        _diagHistoryFull = true;
    }
    size_t cur = strlen(_diagInfo);
    if (cur == 0) {
        snprintf(_diagInfo, sizeof(_diagInfo), "%s", msg);
    } else if (cur + 3 + strlen(msg) < sizeof(_diagInfo)) {
        snprintf(_diagInfo + cur, sizeof(_diagInfo) - cur, " | %s", msg);
    } else {
        // Keep the latest tail instead of wiping earlier context abruptly.
        size_t keep = sizeof(_diagInfo) / 2;
        if (cur > keep) {
            memmove(_diagInfo, _diagInfo + (cur - keep), keep + 1);
            cur = keep;
        }
        if (cur + 3 + strlen(msg) < sizeof(_diagInfo)) {
            snprintf(_diagInfo + cur, sizeof(_diagInfo) - cur, " | %s", msg);
        } else {
            snprintf(_diagInfo, sizeof(_diagInfo), "%s", msg);
        }
    }
    Serial.printf("[SWu] %s\n", msg);
}

bool SwuIkeClient::hmacSha256(const uint8_t *key, size_t keyLen,
                              const uint8_t *data, size_t dataLen,
                              uint8_t out[32]) {
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) return false;
    return mbedtls_md_hmac(info, key, keyLen, data, dataLen, out) == 0;
}

bool SwuIkeClient::hmacSha1(const uint8_t *key, size_t keyLen,
                            const uint8_t *data, size_t dataLen,
                            uint8_t out[20]) {
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if (!info) return false;
    return mbedtls_md_hmac(info, key, keyLen, data, dataLen, out) == 0;
}

bool SwuIkeClient::prf(const uint8_t *key, size_t keyLen,
                       const uint8_t *data, size_t dataLen,
                       uint8_t *out, size_t &outLen) const {
    if (_keys.prfAlg == 2) {
        outLen = 20;
        return hmacSha1(key, keyLen, data, dataLen, out);
    }
    outLen = 32;
    return hmacSha256(key, keyLen, data, dataLen, out);
}

bool SwuIkeClient::prfPlus(const uint8_t *key, size_t keyLen,
                           const uint8_t *seed, size_t seedLen,
                           uint8_t *out, size_t outLen) const {
    uint8_t prev[32] = {0};
    size_t prevLen = 0;
    uint8_t buf[512];
    if (32 + seedLen + 1 > sizeof(buf)) return false;

    size_t produced = 0;
    uint8_t counter = 1;
    while (produced < outLen) {
        size_t pos = 0;
        if (counter > 1) {
            memcpy(buf + pos, prev, prevLen);
            pos += prevLen;
        }
        memcpy(buf + pos, seed, seedLen);
        pos += seedLen;
        buf[pos++] = counter++;

        if (!prf(key, keyLen, buf, pos, prev, prevLen)) return false;
        size_t chunk = (outLen - produced < prevLen) ? (outLen - produced) : prevLen;
        memcpy(out + produced, prev, chunk);
        produced += chunk;
    }
    return true;
}

bool SwuIkeClient::integHash(const uint8_t *key, size_t keyLen,
                             const uint8_t *data, size_t dataLen,
                             uint8_t *outTrunc) const {
    if (_keys.integAlg == 2) {
        uint8_t full[20];
        if (!hmacSha1(key, keyLen, data, dataLen, full)) return false;
        memcpy(outTrunc, full, 12);
        return true;
    }
    uint8_t full[32];
    if (!hmacSha256(key, keyLen, data, dataLen, full)) return false;
    memcpy(outTrunc, full, 16);
    return true;
}

bool SwuIkeClient::generateDh14Keypair() {
    mbedtls_mpi p, g, priv, pub;
    mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&g);
    mbedtls_mpi_init(&priv);
    mbedtls_mpi_init(&pub);

    esp_fill_random(_dhPriv, sizeof(_dhPriv));
    _dhPriv[0] |= 0x80;

    bool ok = (mbedtls_mpi_read_string(&p, 16, kModp2048PrimeHex) == 0) &&
              (mbedtls_mpi_lset(&g, 2) == 0) &&
              (mbedtls_mpi_read_binary(&priv, _dhPriv, sizeof(_dhPriv)) == 0) &&
              (mbedtls_mpi_exp_mod(&pub, &g, &priv, &p, nullptr) == 0) &&
              (mbedtls_mpi_write_binary(&pub, _dhPub, sizeof(_dhPub)) == 0);

    mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&g);
    mbedtls_mpi_free(&priv);
    mbedtls_mpi_free(&pub);
    _dhReady = ok;
    return ok;
}

bool SwuIkeClient::computeDh14Shared(const uint8_t *peerPub, size_t peerPubLen, uint8_t sharedOut[256]) {
    if (!_dhReady || !peerPub || peerPubLen == 0) return false;
    mbedtls_mpi p, priv, peer, shared;
    mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&priv);
    mbedtls_mpi_init(&peer);
    mbedtls_mpi_init(&shared);

    bool ok = (mbedtls_mpi_read_string(&p, 16, kModp2048PrimeHex) == 0) &&
              (mbedtls_mpi_read_binary(&priv, _dhPriv, sizeof(_dhPriv)) == 0) &&
              (mbedtls_mpi_read_binary(&peer, peerPub, peerPubLen) == 0) &&
              (mbedtls_mpi_exp_mod(&shared, &peer, &priv, &p, nullptr) == 0) &&
              (mbedtls_mpi_write_binary(&shared, sharedOut, 256) == 0);

    mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&priv);
    mbedtls_mpi_free(&peer);
    mbedtls_mpi_free(&shared);
    return ok;
}

void SwuIkeClient::parseSelectedSa(const uint8_t *saBody, size_t len) {
    // Parse single accepted Proposal -> Transforms from IKE_SA_INIT response.
    if (!saBody || len < 8) return;
    uint8_t numTransforms = saBody[7];
    size_t pos = 8;
    for (uint8_t i = 0; i < numTransforms && pos + 8 <= len; ++i) {
        uint16_t tLen = getBe16(saBody + pos + 2);
        if (tLen < 8 || pos + tLen > len) break;
        uint8_t tType = saBody[pos + 4];
        uint16_t tId = getBe16(saBody + pos + 6);
        uint16_t keyBits = 0;
        if (tLen >= 12 && getBe16(saBody + pos + 8) == 0x800E) {
            keyBits = getBe16(saBody + pos + 10);
        }
        if (tType == 1) {
            _keys.encrAlg = tId;
            if (keyBits == 128) _keys.encrKeyLen = 16;
            else if (keyBits == 256) _keys.encrKeyLen = 32;
        } else if (tType == 2) {
            _keys.prfAlg = tId;
        } else if (tType == 3) {
            _keys.integAlg = tId;
            if (tId == 2) { _keys.integKeyLen = 20; _keys.integTrunc = 12; }
            else if (tId == 12) { _keys.integKeyLen = 32; _keys.integTrunc = 16; }
        } else if (tType == 4) {
            _keys.dhGroup = tId;
        }
        pos += tLen;
    }
    char d[96];
    snprintf(d, sizeof(d), "SA selected: ENCR=%u(%uB) PRF=%u INTEG=%u DH=%u",
             _keys.encrAlg, _keys.encrKeyLen, _keys.prfAlg, _keys.integAlg, _keys.dhGroup);
    setDiag(d);
}

bool SwuIkeClient::deriveIkeKeys(const uint8_t *sharedSecret, size_t secretLen) {
    uint8_t niNr[sizeof(_ni) + sizeof(_nr)];
    size_t niNrLen = sizeof(_ni) + _nrLen;
    memcpy(niNr, _ni, sizeof(_ni));
    memcpy(niNr + sizeof(_ni), _nr, _nrLen);

    uint8_t skeyseed[32];
    size_t skeyseedLen = 0;
    if (!prf(niNr, niNrLen, sharedSecret, secretLen, skeyseed, skeyseedLen)) {
        return false;
    }

    uint8_t seed[sizeof(niNr) + 16];
    memcpy(seed, niNr, niNrLen);
    memcpy(seed + niNrLen, _spiI, 8);
    memcpy(seed + niNrLen + 8, _spiR, 8);
    size_t seedLen = niNrLen + 16;

    const size_t prfLen = (_keys.prfAlg == 2) ? 20 : 32;
    const size_t total = prfLen + 2 * _keys.integKeyLen + 2 * _keys.encrKeyLen + 2 * prfLen;
    uint8_t keyMat[256];
    if (total > sizeof(keyMat) || !prfPlus(skeyseed, skeyseedLen, seed, seedLen, keyMat, total)) {
        return false;
    }

    size_t off = 0;
    memcpy(_keys.skD,  keyMat + off, prfLen);             off += prfLen;
    memcpy(_keys.skAi, keyMat + off, _keys.integKeyLen);  off += _keys.integKeyLen;
    memcpy(_keys.skAr, keyMat + off, _keys.integKeyLen);  off += _keys.integKeyLen;
    memcpy(_keys.skEi, keyMat + off, _keys.encrKeyLen);   off += _keys.encrKeyLen;
    memcpy(_keys.skEr, keyMat + off, _keys.encrKeyLen);   off += _keys.encrKeyLen;
    memcpy(_keys.skPi, keyMat + off, prfLen);             off += prfLen;
    memcpy(_keys.skPr, keyMat + off, prfLen);
    return true;
}

bool SwuIkeClient::deriveChildSaKeys() {
    uint8_t niNr[sizeof(_ni) + sizeof(_nr)];
    size_t niNrLen = sizeof(_ni) + _nrLen;
    memcpy(niNr, _ni, sizeof(_ni));
    memcpy(niNr + sizeof(_ni), _nr, _nrLen);

    const size_t prfLen = (_keys.prfAlg == 2) ? 20 : 32;
    const size_t total = 2 * _keys.espEncrKeyLen + 2 * _keys.espIntegKeyLen;
    uint8_t mat[160];
    if (total > sizeof(mat) || !prfPlus(_keys.skD, prfLen, niNr, niNrLen, mat, total)) {
        return false;
    }
    size_t off = 0;
    memcpy(_keys.espEncrOut,  mat + off, _keys.espEncrKeyLen);  off += _keys.espEncrKeyLen;
    memcpy(_keys.espIntegOut, mat + off, _keys.espIntegKeyLen); off += _keys.espIntegKeyLen;
    memcpy(_keys.espEncrIn,   mat + off, _keys.espEncrKeyLen);  off += _keys.espEncrKeyLen;
    memcpy(_keys.espIntegIn,  mat + off, _keys.espIntegKeyLen);
    return true;
}

bool SwuIkeClient::deriveEapAkaKeys(const char *identity, const uint8_t ck[16], const uint8_t ik[16],
                                    uint8_t kEncr[16], uint8_t kAut[16], uint8_t msk[64]) {
    if (!identity) return false;
    uint8_t mk[20];
    mbedtls_sha1_context ctx;
    mbedtls_sha1_init(&ctx);
    mbedtls_sha1_starts(&ctx);
    mbedtls_sha1_update(&ctx, reinterpret_cast<const uint8_t *>(identity), strlen(identity));
    mbedtls_sha1_update(&ctx, ik, 16);
    mbedtls_sha1_update(&ctx, ck, 16);
    mbedtls_sha1_finish(&ctx, mk);
    mbedtls_sha1_free(&ctx);

    uint8_t expanded[160];
    fips186Prf(mk, expanded, sizeof(expanded));
    memcpy(kEncr, expanded + 0, 16);
    memcpy(kAut,  expanded + 16, 16);
    memcpy(msk,   expanded + 32, 64);
    return true;
}

bool SwuIkeClient::verifyEapAkaMac(const uint8_t *packet, size_t len, const uint8_t kAut[16]) {
    if (!packet || len < 8 || len > 512) return false;
    uint16_t pktLen = getBe16(packet + 2);
    if (pktLen < 8 || pktLen > len) return false;

    int macOffset = -1;
    size_t offset = 8;
    while (offset + 2 <= pktLen) {
        size_t attrLen = static_cast<size_t>(packet[offset + 1]) * 4;
        if (attrLen == 0 || offset + attrLen > pktLen) return false;
        if (packet[offset] == kEapAkaAtMac) {
            if (macOffset >= 0 || attrLen != 20) return false;
            macOffset = static_cast<int>(offset + 4);
        }
        offset += attrLen;
    }
    if (macOffset < 0 || offset != pktLen) return false;

    uint8_t zeroed[512];
    memcpy(zeroed, packet, pktLen);
    memset(zeroed + macOffset, 0, 16);

    uint8_t want[20];
    if (!hmacSha1(kAut, 16, zeroed, pktLen, want)) return false;

    uint8_t diff = 0;
    for (int i = 0; i < 16; ++i) {
        diff |= static_cast<uint8_t>(want[i] ^ packet[macOffset + i]);
    }
    return diff == 0;
}

size_t SwuIkeClient::buildEapAkaSyncFailure(uint8_t identifier, const uint8_t auts[14], uint8_t out[24]) {
    out[0] = kEapCodeResponse;
    out[1] = identifier;
    out[2] = 0;
    out[3] = 24;
    out[4] = kEapTypeAka;
    out[5] = kEapAkaSyncFailure;
    out[6] = 0;
    out[7] = 0;
    out[8] = kEapAkaAtAuts;
    out[9] = 4;
    memcpy(out + 10, auts, 14);
    return 24;
}

size_t SwuIkeClient::buildEapAkaChallengeResp(uint8_t identifier, const uint8_t *res, size_t resLen,
                                              const uint8_t kAut[16], uint8_t *out, size_t outMax) {
    // AT_RES: [type:1][lenWords:1][resBitLen:2][RES padded to 4B]
    size_t resWords = (4 + resLen + 3) / 4;
    size_t resAttrLen = resWords * 4;
    size_t total = 8 + resAttrLen + 20; // + AT_MAC (20 bytes)
    if (!out || outMax < total) return 0;

    memset(out, 0, total);
    out[0] = kEapCodeResponse;
    out[1] = identifier;
    putBe16(out + 2, static_cast<uint16_t>(total));
    out[4] = kEapTypeAka;
    out[5] = kEapAkaChallenge;

    size_t p = 8;
    out[p + 0] = kEapAkaAtRes;
    out[p + 1] = static_cast<uint8_t>(resWords);
    putBe16(out + p + 2, static_cast<uint16_t>(resLen * 8));
    memcpy(out + p + 4, res, resLen);
    p += resAttrLen;

    out[p + 0] = kEapAkaAtMac;
    out[p + 1] = 5; // 20 bytes
    uint8_t mac[20];
    if (!hmacSha1(kAut, 16, out, total, mac)) return 0;
    memcpy(out + p + 4, mac, 16);
    return total;
}

bool SwuIkeClient::computeSharedKeyAuth(const uint8_t *ikeInitMsg, size_t ikeInitLen,
                                        const uint8_t *nonce, size_t nonceLen,
                                        const uint8_t *skP, size_t skPLen,
                                        const uint8_t *idPayloadBody, size_t idLen,
                                        uint8_t *out, size_t &outLen) const {
    static const uint8_t kKeyPad[] = "Key Pad for IKEv2";
    uint8_t innerKey[32];
    size_t innerKeyLen = 0;
    if (!prf(_keys.msk, sizeof(_keys.msk), kKeyPad, sizeof(kKeyPad) - 1, innerKey, innerKeyLen)) {
        return false;
    }
    uint8_t idHash[32];
    size_t idHashLen = 0;
    if (!prf(skP, skPLen, idPayloadBody, idLen, idHash, idHashLen)) {
        return false;
    }
    uint8_t signedOctets[1024];
    if (ikeInitLen + nonceLen + idHashLen > sizeof(signedOctets)) return false;
    size_t pos = 0;
    memcpy(signedOctets + pos, ikeInitMsg, ikeInitLen); pos += ikeInitLen;
    memcpy(signedOctets + pos, nonce, nonceLen);        pos += nonceLen;
    memcpy(signedOctets + pos, idHash, idHashLen);      pos += idHashLen;
    return prf(innerKey, innerKeyLen, signedOctets, pos, out, outLen);
}

bool SwuIkeClient::buildNatHash(const IPAddress &ip, uint16_t port, uint8_t out[20]) const {
    uint8_t buf[8 + 8 + 4 + 2];
    memcpy(buf + 0, _spiI, 8);
    memcpy(buf + 8, _spiR, 8);
    buf[16] = ip[0]; buf[17] = ip[1]; buf[18] = ip[2]; buf[19] = ip[3];
    putBe16(buf + 20, port);
    mbedtls_sha1(buf, sizeof(buf), out);
    return true;
}

void SwuIkeClient::writeIkeHeader(uint8_t *buf, uint8_t nextPayload, uint8_t exchangeType,
                                  uint8_t flags, uint32_t msgId, uint32_t totalLen) {
    memcpy(buf + 0, _spiI, 8);
    memcpy(buf + 8, _spiR, 8);
    buf[16] = nextPayload;
    buf[17] = kIkeMajorMinor;
    buf[18] = exchangeType;
    buf[19] = flags;
    putBe32(buf + 20, msgId);
    putBe32(buf + 24, totalLen);
}

size_t SwuIkeClient::buildSaInitPacket(uint8_t *out, size_t outMax) {
    constexpr size_t kPropLen = 44;
    constexpr size_t kSaLen = 4 + 2 * kPropLen;
    constexpr size_t kKeLen = 8 + 256;
    constexpr size_t kNonceLen = 4 + sizeof(_ni); // 20B (16B nonce, matches iPhone)
    constexpr size_t kNatNotifLen = 8 + 20;
    constexpr size_t kFragNotifLen = 8;
    constexpr size_t kTotalLen = 28 + kSaLen + kKeLen + kNonceLen + 2 * kNatNotifLen + kFragNotifLen;
    if (!out || outMax < kTotalLen || !_dhReady) return 0;

    memset(out, 0, kTotalLen);
    size_t pos = 28;

    out[pos + 0] = kPayloadKe;
    putBe16(out + pos + 2, kSaLen);
    size_t p = pos + 4;

    // Proposal #1: AES-CBC-256 / PRF-HMAC-SHA256 / INTEG-HMAC-SHA256-128 / DH-14
    out[p + 0] = 2; putBe16(out + p + 2, kPropLen);
    out[p + 4] = 1; out[p + 5] = 1; out[p + 6] = 0; out[p + 7] = 4; p += 8;
    out[p + 0] = 3; putBe16(out + p + 2, 12); out[p + 4] = 1; putBe16(out + p + 6, 12);
    putBe16(out + p + 8, 0x800E); putBe16(out + p + 10, 256); p += 12;
    out[p + 0] = 3; putBe16(out + p + 2, 8); out[p + 4] = 2; putBe16(out + p + 6, 5); p += 8;
    out[p + 0] = 3; putBe16(out + p + 2, 8); out[p + 4] = 3; putBe16(out + p + 6, 12); p += 8;
    out[p + 0] = 0; putBe16(out + p + 2, 8); out[p + 4] = 4; putBe16(out + p + 6, 14); p += 8;

    // Proposal #2: AES-CBC-128 / PRF-HMAC-SHA1 / INTEG-HMAC-SHA1-96 / DH-14
    out[p + 0] = 0; putBe16(out + p + 2, kPropLen);
    out[p + 4] = 2; out[p + 5] = 1; out[p + 6] = 0; out[p + 7] = 4; p += 8;
    out[p + 0] = 3; putBe16(out + p + 2, 12); out[p + 4] = 1; putBe16(out + p + 6, 12);
    putBe16(out + p + 8, 0x800E); putBe16(out + p + 10, 128); p += 12;
    out[p + 0] = 3; putBe16(out + p + 2, 8); out[p + 4] = 2; putBe16(out + p + 6, 2); p += 8;
    out[p + 0] = 3; putBe16(out + p + 2, 8); out[p + 4] = 3; putBe16(out + p + 6, 2); p += 8;
    out[p + 0] = 0; putBe16(out + p + 2, 8); out[p + 4] = 4; putBe16(out + p + 6, 14);
    pos += kSaLen;

    out[pos + 0] = kPayloadNonce;
    putBe16(out + pos + 2, kKeLen);
    putBe16(out + pos + 4, 14);
    memcpy(out + pos + 8, _dhPub, 256);
    pos += kKeLen;

    out[pos + 0] = kPayloadNotify;
    putBe16(out + pos + 2, kNonceLen);
    memcpy(out + pos + 4, _ni, sizeof(_ni));
    pos += kNonceLen;

    // --- NOTIFY: NAT_DETECTION_SOURCE_IP (use actual source port 500 for SA_INIT) ---
    out[pos + 0] = kPayloadNotify;
    putBe16(out + pos + 2, kNatNotifLen);
    putBe16(out + pos + 6, kNotifyNatDetSrc);
    buildNatHash(WiFi.localIP(), _remotePort, out + pos + 8);
    pos += kNatNotifLen;

    out[pos + 0] = kPayloadNotify;
    putBe16(out + pos + 2, kNatNotifLen);
    putBe16(out + pos + 6, kNotifyNatDetDst);
    buildNatHash(_epdgIp, _remotePort, out + pos + 8);
    pos += kNatNotifLen;

    out[pos + 0] = kPayloadNone;
    putBe16(out + pos + 2, kFragNotifLen);
    putBe16(out + pos + 6, kNotifyFragmentation);
    pos += kFragNotifLen;

    writeIkeHeader(out, kPayloadSa, kExchSaInit, kFlagsInitiator, _msgId, pos);
    return pos;
}

bool SwuIkeClient::encryptAndSendIke(uint8_t exchangeType, uint8_t flags, uint32_t msgId,
                                     uint8_t innerNextPayload, const uint8_t *plain, size_t plainLen) {
    const size_t padLen = 15 - (plainLen % 16);
    const size_t encLen = plainLen + padLen + 1;
    const size_t skLen = 4 + 16 + encLen + _keys.integTrunc;
    const size_t ikeLen = 28 + skLen;
    uint8_t frame[4 + 1024];
    if (4 + ikeLen > sizeof(frame)) return false;

    // 4-byte non-ESP marker for NAT-T UDP/4500.
    memset(frame, 0, 4);
    uint8_t *pkt = frame + 4;
    writeIkeHeader(pkt, kPayloadSk, exchangeType, flags, msgId, ikeLen);

    uint8_t *sk = pkt + 28;
    sk[0] = innerNextPayload;
    sk[1] = 0;
    putBe16(sk + 2, static_cast<uint16_t>(skLen));

    uint8_t iv[16];
    esp_fill_random(iv, sizeof(iv));
    memcpy(sk + 4, iv, 16);

    uint8_t pt[768];
    if (encLen > sizeof(pt)) return false;
    memcpy(pt, plain, plainLen);
    memset(pt + plainLen, static_cast<int>(padLen), padLen);
    pt[plainLen + padLen] = static_cast<uint8_t>(padLen);

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_enc(&aes, _keys.skEi, _keys.encrKeyLen * 8);
    uint8_t ivCopy[16];
    memcpy(ivCopy, iv, 16);
    if (rc == 0) {
        rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, encLen, ivCopy, pt, sk + 20);
    }
    mbedtls_aes_free(&aes);
    if (rc != 0) return false;

    // Compute integrity checksum (ICV) over IKE header + SK header + IV + ciphertext.
    if (!integHash(_keys.skAi, _keys.integKeyLen, pkt, ikeLen - _keys.integTrunc,
                   pkt + ikeLen - _keys.integTrunc)) {
        return false;
    }

    WiFiUDP &sock = (_remotePort == IKE_PORT_NATT) ? _udp4500 : _udp500;
    sock.beginPacket(_epdgIp, _remotePort);
    if (_remotePort == IKE_PORT_NATT) {
        sock.write(frame, 4 + ikeLen);
    } else {
        sock.write(pkt, ikeLen);
    }
    _txCount++;
    _lastActivityMs = millis();
    return sock.endPacket() == 1;
}

bool SwuIkeClient::decryptSkPayload(const uint8_t *ikePkt, size_t ikeLen,
                                    uint8_t &innerNextPayload,
                                    uint8_t *plainOut, size_t plainMax, size_t &plainLen) const {
    plainLen = 0;
    if (!ikePkt || ikeLen < 28 + 4 + 16 + 16 + _keys.integTrunc) return false;
    if (ikePkt[16] != kPayloadSk) return false;

    uint16_t skLen = getBe16(ikePkt + 30);
    if (28 + skLen > ikeLen || skLen < 4 + 16 + 16 + _keys.integTrunc) return false;

    // Verify responder ICV using SK_ar.
    uint8_t expectedIcv[16];
    size_t authArea = 28 + skLen - _keys.integTrunc;
    if (!integHash(_keys.skAr, _keys.integKeyLen, ikePkt, authArea, expectedIcv)) return false;
    if (memcmp(expectedIcv, ikePkt + authArea, _keys.integTrunc) != 0) {
        // Also check 12-byte truncation in case peer uses SHA-256-96 or mismatch
        Serial.printf("[SWu] SK ICV verification FAILED (len=%u sk=%u auth=%u tr=%u)\n",
                      static_cast<unsigned>(ikeLen), skLen,
                      static_cast<unsigned>(authArea), _keys.integTrunc);
        return false;
    }

    innerNextPayload = ikePkt[28];
    uint8_t iv[16];
    memcpy(iv, ikePkt + 32, 16);
    size_t encLen = skLen - 4 - 16 - _keys.integTrunc;
    if ((encLen % 16) != 0 || encLen > plainMax) return false;

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_dec(&aes, _keys.skEr, _keys.encrKeyLen * 8);
    if (rc == 0) {
        rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, encLen, iv, ikePkt + 48, plainOut);
    }
    mbedtls_aes_free(&aes);
    if (rc != 0) return false;

    uint8_t padLen = plainOut[encLen - 1];
    if (static_cast<size_t>(padLen) + 1 > encLen) return false;
    plainLen = encLen - padLen - 1;
    return true;
}

bool SwuIkeClient::sendIkeAuthInit() {
    // Build IDi | IDr("ims") | CP(IP4, DNS, P_CSCF) | SAi2(dual ESP) | TSi | TSr
    esp_fill_random(reinterpret_cast<uint8_t *>(&_keys.espSpiIn), sizeof(_keys.espSpiIn));
    _msgId = 1;

    uint8_t plain[448];
    size_t pos = 0;

    // 1. IDi (ID_RFC822_ADDR = 3)
    size_t naiLen = strlen(_id.nai);
    _idiBodyLen = 4 + naiLen;
    _idiBody[0] = 3; _idiBody[1] = 0; _idiBody[2] = 0; _idiBody[3] = 0;
    memcpy(_idiBody + 4, _id.nai, naiLen);

    // Build payload chain dynamically from active CarrierProfile (no hardcoded rules!).
    const char *apn = _profile.apn[0] ? _profile.apn : "ims";
    const size_t apnLen = strlen(apn);
    const uint16_t pcscfAttr = (_profile.pcscfAttrType == 16384) ? 16384 : 20;

    uint8_t nextAfterIdi = _profile.useInitialContact ? kPayloadNotify
                         : (_profile.useEapOnly ? kPayloadNotify : kPayloadIDr);
    plain[pos++] = nextAfterIdi; plain[pos++] = 0;
    putBe16(plain + pos, static_cast<uint16_t>(4 + _idiBodyLen)); pos += 2;
    memcpy(plain + pos, _idiBody, _idiBodyLen); pos += _idiBodyLen;

    // 2. Optional NOTIFY(INITIAL_CONTACT = 16384)
    if (_profile.useInitialContact) {
        uint8_t nxt = _profile.useEapOnly ? kPayloadNotify : kPayloadIDr;
        plain[pos++] = nxt; plain[pos++] = 0;
        putBe16(plain + pos, 8); pos += 2;
        plain[pos++] = 0; plain[pos++] = 0;
        putBe16(plain + pos, kNotifyInitialContact); pos += 2;
    }

    // 2b. Optional NOTIFY(EAP_ONLY_AUTHENTICATION = 16417, RFC 5998)
    if (_profile.useEapOnly) {
        plain[pos++] = kPayloadIDr; plain[pos++] = 0;
        putBe16(plain + pos, 8); pos += 2;
        plain[pos++] = 0; plain[pos++] = 0;
        putBe16(plain + pos, kNotifyEapOnly); pos += 2;
    }

    // 3. IDr (ID_FQDN = 2, APN from profile)
    plain[pos++] = _profile.useCertReq ? kPayloadCertReq : kPayloadCp; plain[pos++] = 0;
    putBe16(plain + pos, static_cast<uint16_t>(4 + 4 + apnLen)); pos += 2;
    plain[pos++] = 2; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
    memcpy(plain + pos, apn, apnLen); pos += apnLen;

    // 4. Optional CERTREQ (encoding 4 = X.509 certificate signature)
    if (_profile.useCertReq) {
        plain[pos++] = kPayloadCp; plain[pos++] = 0;
        putBe16(plain + pos, 5); pos += 2;
        plain[pos++] = 4;
    }

    // 5. CP (CFG_REQUEST = 1)
    size_t cpAttrsLen = 12; // 3 x 4-byte empty attributes
    plain[pos++] = kPayloadSa; plain[pos++] = 0;
    putBe16(plain + pos, static_cast<uint16_t>(4 + 4 + cpAttrsLen)); pos += 2;
    plain[pos++] = 1; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
    putBe16(plain + pos, kCfgInternalIp4Addr); putBe16(plain + pos + 2, 0); pos += 4;
    putBe16(plain + pos, kCfgInternalIp4Dns);  putBe16(plain + pos + 2, 0); pos += 4;
    putBe16(plain + pos, pcscfAttr);           putBe16(plain + pos + 2, 0); pos += 4;

    // 6. SAi2 (dual ESP proposals: AES-CBC-256/SHA256 & AES-CBC-128/SHA1)
    constexpr size_t kEspPropLen = 40; // 12 hdr(SPI=4) + 12 encr + 8 integ + 8 esn
    plain[pos++] = kPayloadTSi; plain[pos++] = 0;
    putBe16(plain + pos, static_cast<uint16_t>(4 + 2 * kEspPropLen)); pos += 2;

    // Proposal #1: AES-CBC-256 / HMAC-SHA256-128 / ESN=0
    plain[pos++] = 2; plain[pos++] = 0; putBe16(plain + pos, kEspPropLen); pos += 2;
    plain[pos++] = 1; plain[pos++] = 3; plain[pos++] = 4; plain[pos++] = 3;
    putBe32(plain + pos, _keys.espSpiIn); pos += 4;
    plain[pos++] = 3; plain[pos++] = 0; putBe16(plain + pos, 12); pos += 2;
    plain[pos++] = 1; plain[pos++] = 0; putBe16(plain + pos, 12); pos += 2;
    putBe16(plain + pos, 0x800E); putBe16(plain + pos + 2, 256); pos += 4;
    plain[pos++] = 3; plain[pos++] = 0; putBe16(plain + pos, 8); pos += 2;
    plain[pos++] = 3; plain[pos++] = 0; putBe16(plain + pos, 12); pos += 2;
    plain[pos++] = 0; plain[pos++] = 0; putBe16(plain + pos, 8); pos += 2;
    plain[pos++] = 5; plain[pos++] = 0; putBe16(plain + pos, 0); pos += 2;

    // Proposal #2: AES-CBC-128 / HMAC-SHA1-96 / ESN=0
    plain[pos++] = 0; plain[pos++] = 0; putBe16(plain + pos, kEspPropLen); pos += 2;
    plain[pos++] = 2; plain[pos++] = 3; plain[pos++] = 4; plain[pos++] = 3;
    putBe32(plain + pos, _keys.espSpiIn); pos += 4;
    plain[pos++] = 3; plain[pos++] = 0; putBe16(plain + pos, 12); pos += 2;
    plain[pos++] = 1; plain[pos++] = 0; putBe16(plain + pos, 12); pos += 2;
    putBe16(plain + pos, 0x800E); putBe16(plain + pos + 2, 128); pos += 4;
    plain[pos++] = 3; plain[pos++] = 0; putBe16(plain + pos, 8); pos += 2;
    plain[pos++] = 3; plain[pos++] = 0; putBe16(plain + pos, 2); pos += 2;
    plain[pos++] = 0; plain[pos++] = 0; putBe16(plain + pos, 8); pos += 2;
    plain[pos++] = 5; plain[pos++] = 0; putBe16(plain + pos, 0); pos += 2;

    // 7. TSi (0.0.0.0 - 255.255.255.255, port 0..65535)
    plain[pos++] = kPayloadTSr; plain[pos++] = 0;
    putBe16(plain + pos, 24); pos += 2;
    plain[pos++] = 1; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
    plain[pos++] = 7; plain[pos++] = 0; putBe16(plain + pos, 16); pos += 2;
    putBe16(plain + pos, 0); putBe16(plain + pos + 2, 65535); pos += 4;
    plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
    plain[pos++] = 255; plain[pos++] = 255; plain[pos++] = 255; plain[pos++] = 255;

    // 8. TSr (0.0.0.0 - 255.255.255.255, port 0..65535)
    plain[pos++] = kPayloadNone; plain[pos++] = 0;
    putBe16(plain + pos, 24); pos += 2;
    plain[pos++] = 1; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
    plain[pos++] = 7; plain[pos++] = 0; putBe16(plain + pos, 16); pos += 2;
    putBe16(plain + pos, 0); putBe16(plain + pos + 2, 65535); pos += 4;
    plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
    plain[pos++] = 255; plain[pos++] = 255; plain[pos++] = 255; plain[pos++] = 255;

    if (!encryptAndSendIke(kExchIkeAuth, kFlagsInitiator, _msgId, kPayloadIDi, plain, pos)) {
        setError("Failed to encrypt/send IKE_AUTH #1");
        return false;
    }
    _state = SwuState::IKE_AUTH_WAIT_EAP;
    char d[64];
    snprintf(d, sizeof(d), "AUTH1 sent (%uB) UDP/%u", static_cast<unsigned>(pos), _remotePort);
    setDiag(d);
    return true;
}

void SwuIkeClient::handleIkeAuthReply(const uint8_t *plain, size_t plainLen, uint8_t firstPayload) {
    size_t pos = 0;
    uint8_t pType = firstPayload;
    bool gotEapSuccess = false;

    while (pType != kPayloadNone && pos + 4 <= plainLen) {
        uint8_t nextP = plain[pos];
        uint16_t pLen = getBe16(plain + pos + 2);
        if (pLen < 4 || pos + pLen > plainLen) break;
        const uint8_t *body = plain + pos + 4;
        size_t bLen = pLen - 4;

        if (pType == kPayloadNotify && bLen >= 4) {
            uint16_t nType = getBe16(body + 2);
            char d[96];
            snprintf(d, sizeof(d), "IKE_AUTH NOTIFY=%u", nType);
            setDiag(d);
            if (nType == 24 || nType == 36 || nType == 14) {
                setError(d);
                return;
            }
        } else if (pType == kPayloadEap && bLen >= 4) {
            uint8_t code = body[0];
            uint8_t ident = body[1];
            uint8_t eapType = (bLen >= 5) ? body[4] : 0;
            uint8_t subtype = (bLen >= 6) ? body[5] : 0;

            if (code == kEapCodeRequest && eapType == kEapTypeAka && subtype == kEapAkaIdentity) {
                // Reply with AT_IDENTITY = NAI
                size_t idLen = strlen(_id.nai);
                size_t attrWords = (4 + idLen + 3) / 4;
                uint8_t eapResp[160] = {0};
                size_t eLen = 8 + attrWords * 4;
                eapResp[0] = kEapCodeResponse; eapResp[1] = ident;
                putBe16(eapResp + 2, static_cast<uint16_t>(eLen));
                eapResp[4] = kEapTypeAka; eapResp[5] = kEapAkaIdentity;
                eapResp[8] = kEapAkaAtIdentity; eapResp[9] = static_cast<uint8_t>(attrWords);
                putBe16(eapResp + 10, static_cast<uint16_t>(idLen));
                memcpy(eapResp + 12, _id.nai, idLen);

                uint8_t out[180];
                out[0] = kPayloadNone; out[1] = 0; putBe16(out + 2, static_cast<uint16_t>(4 + eLen));
                memcpy(out + 4, eapResp, eLen);
                _msgId++;
                encryptAndSendIke(kExchIkeAuth, kFlagsInitiator, _msgId, kPayloadEap, out, 4 + eLen);
                setDiag("Replied EAP-AKA Identity");
                return;
            }

            if (code == kEapCodeRequest && eapType == kEapTypeAka && subtype == kEapAkaChallenge) {
                SimAuthResult auth;
                if (!processEapAkaChallenge(body, bLen, auth)) return;

                uint8_t eapResp[128];
                size_t eLen = 0;
                if (auth.syncFailure && auth.autsLen == 14) {
                    eLen = buildEapAkaSyncFailure(ident, auth.auts, eapResp);
                    setDiag("SIM sync failure -> sent EAP-AKA AUTS");
                } else if (auth.ok) {
                    eLen = buildEapAkaChallengeResp(ident, auth.res, auth.resLen, _keys.kAut, eapResp, sizeof(eapResp));
                    setDiag("SIM AUTH OK -> sent EAP-AKA Challenge Response");
                }
                if (eLen > 0) {
                    uint8_t out[160];
                    out[0] = kPayloadNone; out[1] = 0; putBe16(out + 2, static_cast<uint16_t>(4 + eLen));
                    memcpy(out + 4, eapResp, eLen);
                    _msgId++;
                    encryptAndSendIke(kExchIkeAuth, kFlagsInitiator, _msgId, kPayloadEap, out, 4 + eLen);
                    _state = SwuState::IKE_AUTH_SEND_RES;
                }
                return;
            }

            if (code == kEapCodeSuccess) {
                gotEapSuccess = true;
            } else if (code == kEapCodeFailure) {
                setError("ePDG returned EAP-Failure (check VoWiFi provisioning/SIM)");
                return;
            }
        } else if (pType == kPayloadCp && bLen >= 4) {
            // Parse CFG_REPLY attributes.
            size_t cp = 4;
            while (cp + 4 <= bLen) {
                uint16_t attrType = getBe16(body + cp) & 0x7FFF;
                uint16_t attrLen = getBe16(body + cp + 2);
                cp += 4;
                if (cp + attrLen > bLen) break;
                if (attrType == kCfgInternalIp4Addr && attrLen == 4) {
                    _innerIp = IPAddress(body[cp], body[cp + 1], body[cp + 2], body[cp + 3]);
                } else if (attrType == kCfgPcscfIp4Addr && attrLen == 4) {
                    _pcscfIp = IPAddress(body[cp], body[cp + 1], body[cp + 2], body[cp + 3]);
                }
                cp += attrLen;
            }
        } else if (pType == kPayloadSa && bLen >= 12) {
            parseSelectedChildSa(body, bLen);
        }

        pos += pLen;
        pType = nextP;
    }

    if (gotEapSuccess) {
        // Send final AUTH payload using EAP MSK.
        uint8_t authData[32];
        size_t authLen = 0;
        const size_t prfLen = (_keys.prfAlg == 2) ? 20 : 32;
        if (computeSharedKeyAuth(_lastInitMsg, _lastInitLen, _nr, _nrLen,
                                 _keys.skPi, prfLen, _idiBody, _idiBodyLen,
                                 authData, authLen)) {
            uint8_t out[64];
            out[0] = kPayloadNone; out[1] = 0; putBe16(out + 2, static_cast<uint16_t>(8 + authLen));
            out[4] = 2; out[5] = 0; out[6] = 0; out[7] = 0;
            memcpy(out + 8, authData, authLen);
            _msgId++;
            encryptAndSendIke(kExchIkeAuth, kFlagsInitiator, _msgId, kPayloadAuth, out, 8 + authLen);
            _state = SwuState::IKE_AUTH_SEND_FINAL;
            char d[96];
            snprintf(d, sizeof(d), "EAP-Success -> AUTH(%uB, init=%u, nr=%u, prf=%u)",
                     static_cast<unsigned>(authLen),
                     static_cast<unsigned>(_lastInitLen),
                     static_cast<unsigned>(_nrLen),
                     static_cast<unsigned>(_keys.prfAlg));
            setDiag(d);
        }
        return;
    }

    if (_innerIp != IPAddress(0, 0, 0, 0)) {
        deriveChildSaKeys();
        _state = SwuState::TUNNEL_UP;
        _lastRxMs = millis();
        char d[128];
        snprintf(d, sizeof(d), "TUNNEL_UP inner=%s pcscf=%s spiOut=%08lX",
                 _innerIp.toString().c_str(), _pcscfIp.toString().c_str(),
                 static_cast<unsigned long>(_keys.espSpiOut));
        setDiag(d);
    }
}

bool SwuIkeClient::processEapAkaChallenge(const uint8_t *eapPayload, size_t len, SimAuthResult &authOut) {
    if (!eapPayload || len < 12) return false;

    const uint8_t *randPtr = nullptr;
    const uint8_t *autnPtr = nullptr;
    size_t pos = 8;
    while (pos + 2 <= len) {
        uint8_t attrType = eapPayload[pos];
        size_t attrLenBytes = static_cast<size_t>(eapPayload[pos + 1]) * 4;
        if (attrLenBytes < 4 || pos + attrLenBytes > len) break;

        if (attrType == kEapAkaAtRand && attrLenBytes >= 20) randPtr = eapPayload + pos + 4;
        else if (attrType == kEapAkaAtAutn && attrLenBytes >= 20) autnPtr = eapPayload + pos + 4;
        pos += attrLenBytes;
    }
    if (!randPtr || !autnPtr) {
        setError("EAP-AKA challenge missing AT_RAND or AT_AUTN");
        return false;
    }

    // Ensure USIM is selected before AUTHENTICATE.
    if (!_sim.authenticate3g(randPtr, autnPtr, authOut)) {
        _sim.selectUsimAid(_id);
        if (!_sim.authenticate3g(randPtr, autnPtr, authOut)) {
            setError("SIM AUTHENTICATE APDU failed");
            return false;
        }
    }

    if (authOut.ok) {
        deriveEapAkaKeys(_id.nai, authOut.ck, authOut.ik, _keys.kEncr, _keys.kAut, _keys.msk);
        if (!verifyEapAkaMac(eapPayload, len, _keys.kAut)) {
            setDiag("WARN: EAP-AKA AT_MAC mismatch");
        } else {
            setDiag("EAP-AKA AT_MAC OK");
        }
    }
    return true;
}

static uint16_t ipChecksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += static_cast<uint32_t>((data[i] << 8) | data[i + 1]);
    }
    if (len & 1) sum += static_cast<uint32_t>(data[len - 1] << 8);
    while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFFU);
}

void SwuIkeClient::parseSelectedChildSa(const uint8_t *saBody, size_t len) {
    if (!saBody || len < 12) return;
    uint8_t numTrans = saBody[7];
    _keys.espSpiOut = getBe32(saBody + 8);
    size_t pos = 12;
    for (uint8_t i = 0; i < numTrans && pos + 8 <= len; ++i) {
        uint16_t tLen = getBe16(saBody + pos + 2);
        if (tLen < 8 || pos + tLen > len) break;
        uint8_t tType = saBody[pos + 4];
        uint16_t tId = getBe16(saBody + pos + 6);
        uint16_t keyBits = 0;
        if (tLen >= 12 && getBe16(saBody + pos + 8) == 0x800E) {
            keyBits = getBe16(saBody + pos + 10);
        }
        if (tType == 1 && keyBits == 128) _keys.espEncrKeyLen = 16;
        else if (tType == 1 && keyBits == 256) _keys.espEncrKeyLen = 32;
        else if (tType == 3) {
            _keys.espIntegAlg = tId;
            if (tId == 2) { _keys.espIntegKeyLen = 20; _keys.espIntegTrunc = 12; }
            else if (tId == 12) { _keys.espIntegKeyLen = 32; _keys.espIntegTrunc = 16; }
        }
        pos += tLen;
    }
}

bool SwuIkeClient::sendEspInnerPacket(const uint8_t *ipPacket, size_t len) {
    if (_state != SwuState::TUNNEL_UP || !ipPacket || len == 0) return false;
    // RFC 4303 ESP: [SPI:4][Seq:4][IV:16][AES-CBC(payload + pad + padLen + nextHdr=4)][ICV]
    const size_t rem = (len + 2) % 16;
    const size_t padLen = (rem == 0) ? 0 : (16 - rem);
    const size_t encLen = len + padLen + 2;
    const size_t total = 8 + 16 + encLen + _keys.espIntegTrunc;
    static uint8_t pkt[1600];
    if (total > sizeof(pkt)) return false;

    putBe32(pkt + 0, _keys.espSpiOut);
    putBe32(pkt + 4, _keys.espSeqOut++);
    uint8_t iv[16];
    esp_fill_random(iv, sizeof(iv));
    memcpy(pkt + 8, iv, 16);

    static uint8_t pt[1480];
    if (encLen > sizeof(pt)) return false;
    memcpy(pt, ipPacket, len);
    for (size_t i = 0; i < padLen; ++i) pt[len + i] = static_cast<uint8_t>(i + 1);
    pt[len + padLen] = static_cast<uint8_t>(padLen);
    pt[len + padLen + 1] = 4; // IPv4

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, _keys.espEncrOut, _keys.espEncrKeyLen * 8);
    uint8_t ivCopy[16];
    memcpy(ivCopy, iv, 16);
    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, encLen, ivCopy, pt, pkt + 24);
    mbedtls_aes_free(&aes);

    if (_keys.espIntegAlg == 2) {
        uint8_t full[20];
        hmacSha1(_keys.espIntegOut, _keys.espIntegKeyLen, pkt, total - _keys.espIntegTrunc, full);
        memcpy(pkt + total - _keys.espIntegTrunc, full, _keys.espIntegTrunc);
    } else {
        uint8_t full[32];
        hmacSha256(_keys.espIntegOut, _keys.espIntegKeyLen, pkt, total - _keys.espIntegTrunc, full);
        memcpy(pkt + total - _keys.espIntegTrunc, full, _keys.espIntegTrunc);
    }

    _udp4500.beginPacket(_epdgIp, IKE_PORT_NATT);
    _udp4500.write(pkt, total);
    _txCount++;
    return _udp4500.endPacket() == 1;
}

bool SwuIkeClient::sendEspInnerUdp(const IPAddress &dstIp, uint16_t dstPort, uint16_t srcPort,
                                   const uint8_t *payload, size_t payloadLen) {
    if (_state != SwuState::TUNNEL_UP || !payload || payloadLen == 0) return false;
    const size_t udpLen = 8 + payloadLen;
    const size_t ipLen = 20 + udpLen;
    static uint8_t pkt[1440];
    if (ipLen > sizeof(pkt)) return false;

    // IPv4 header (20 bytes)
    memset(pkt, 0, 20);
    pkt[0] = 0x45;
    putBe16(pkt + 2, static_cast<uint16_t>(ipLen));
    putBe16(pkt + 4, _ipId++);
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12] = _innerIp[0]; pkt[13] = _innerIp[1]; pkt[14] = _innerIp[2]; pkt[15] = _innerIp[3];
    pkt[16] = dstIp[0];    pkt[17] = dstIp[1];    pkt[18] = dstIp[2];    pkt[19] = dstIp[3];
    putBe16(pkt + 10, ipChecksum(pkt, 20));

    // UDP header (8 bytes) with full IPv4 pseudo-header checksum
    putBe16(pkt + 20, srcPort);
    putBe16(pkt + 22, dstPort);
    putBe16(pkt + 24, static_cast<uint16_t>(udpLen));
    putBe16(pkt + 26, 0);
    memcpy(pkt + 28, payload, payloadLen);
    {
        uint32_t sum = 0;
        // IPv4 pseudo-header: srcIp, dstIp, zero, proto(17), udpLen
        sum += static_cast<uint32_t>((pkt[12] << 8) | pkt[13]);
        sum += static_cast<uint32_t>((pkt[14] << 8) | pkt[15]);
        sum += static_cast<uint32_t>((pkt[16] << 8) | pkt[17]);
        sum += static_cast<uint32_t>((pkt[18] << 8) | pkt[19]);
        sum += 17U;
        sum += static_cast<uint32_t>(udpLen);
        for (size_t i = 0; i < udpLen; i += 2) {
            uint16_t w = static_cast<uint16_t>(pkt[20 + i] << 8);
            if (i + 1 < udpLen) w |= pkt[20 + i + 1];
            sum += w;
        }
        while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
        uint16_t csum = static_cast<uint16_t>(~sum & 0xFFFFU);
        if (csum == 0) csum = 0xFFFFU;
        putBe16(pkt + 26, csum);
    }

    return sendEspInnerPacket(pkt, ipLen);
}

void SwuIkeClient::handleIncomingEspPacket(const uint8_t *buf, size_t len) {
    const size_t icvLen = _keys.espIntegTrunc;
    if (len < 8 + 16 + 16 + icvLen) return;
    uint32_t spi = getBe32(buf);
    if (spi != _keys.espSpiIn) return;

    const size_t authLen = len - icvLen;
    uint8_t calc[32];
    if (_keys.espIntegAlg == 2) {
        if (!hmacSha1(_keys.espIntegIn, _keys.espIntegKeyLen, buf, authLen, calc)) return;
    } else {
        if (!hmacSha256(_keys.espIntegIn, _keys.espIntegKeyLen, buf, authLen, calc)) return;
    }
    if (memcmp(calc, buf + authLen, icvLen) != 0) return;
    _lastRxMs = millis();

    const size_t encLen = authLen - 24;
    if (encLen == 0 || (encLen % 16) != 0 || encLen > 1480) return;

    uint8_t iv[16];
    memcpy(iv, buf + 8, 16);
    static uint8_t pt[1480];
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes, _keys.espEncrIn, _keys.espEncrKeyLen * 8);
    mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, encLen, iv, buf + 24, pt);
    mbedtls_aes_free(&aes);

    uint8_t padLen = pt[encLen - 2];
    uint8_t nextHdr = pt[encLen - 1];
    if (nextHdr != 4 || static_cast<size_t>(padLen) + 2 > encLen) return;
    size_t ipLen = encLen - padLen - 2;
    if (_innerCb && ipLen >= 20) {
        _innerCb(pt, ipLen);
    }
}

void SwuIkeClient::sendNatKeepalive() {
    const uint8_t ka = 0xFF;
    _udp4500.beginPacket(_epdgIp, IKE_PORT_NATT);
    _udp4500.write(&ka, 1);
    _udp4500.endPacket();
}

bool SwuIkeClient::start(const SimIdentity &id, const char *epdgOverride, uint16_t initPort,
                         const CarrierProfile *profile) {
    _id = id;
    _profile = profile ? *profile : CarrierProfile{};
    _lastError[0] = '\0';
    _rxCount = 0;
    _txCount = 0;
    _retries = 0;
    _nrLen = 0;
    _autoReconnect = true;
    _lastRxMs = millis();
    _dpdPending = false;
    _innerIp = IPAddress();
    _pcscfIp = IPAddress();

    if (WiFi.status() != WL_CONNECTED) {
        setError("Wi-Fi not connected");
        return false;
    }

    if (epdgOverride && epdgOverride[0] != '\0') {
        snprintf(_epdgFqdn, sizeof(_epdgFqdn), "%s", epdgOverride);
    } else if (_profile.epdgFqdn[0] != '\0') {
        snprintf(_epdgFqdn, sizeof(_epdgFqdn), "%s", _profile.epdgFqdn);
    } else if (_id.epdgFqdn[0] != '\0') {
        snprintf(_epdgFqdn, sizeof(_epdgFqdn), "%s", _id.epdgFqdn);
    } else {
        setError("ePDG FQDN missing");
        return false;
    }

    if (_profile.initPort == 4500 && initPort == 500) {
        initPort = 4500;
    }

    _state = SwuState::DNS_RESOLVING;
    if (WiFi.hostByName(_epdgFqdn, _epdgIp) != 1) {
        setError("DNS resolution failed for ePDG FQDN");
        return false;
    }

    if (!generateDh14Keypair()) {
        setError("DH-14 keypair generation failed");
        return false;
    }

    esp_fill_random(_spiI, sizeof(_spiI));
    memset(_spiR, 0, sizeof(_spiR));
    esp_fill_random(_ni, sizeof(_ni));
    _msgId = 0;
    _remotePort = (initPort == IKE_PORT_NATT) ? IKE_PORT_NATT : IKE_PORT_INIT;

    _udp500.stop();
    _udp4500.stop();
    if (!_udp500.begin(IKE_PORT_INIT)) {
        setError("Failed to bind local UDP 500");
        return false;
    }
    if (!_udp4500.begin(IKE_PORT_NATT)) {
        setError("Failed to bind local UDP 4500");
        return false;
    }

    _lastInitLen = buildSaInitPacket(_lastInitMsg, sizeof(_lastInitMsg));
    if (_lastInitLen == 0) {
        setError("Failed to build IKE_SA_INIT");
        return false;
    }

    WiFiUDP &sock = (_remotePort == IKE_PORT_NATT) ? _udp4500 : _udp500;
    sock.beginPacket(_epdgIp, _remotePort);
    if (_remotePort == IKE_PORT_NATT) {
        const uint8_t zero4[4] = {0, 0, 0, 0};
        sock.write(zero4, 4);
    }
    sock.write(_lastInitMsg, _lastInitLen);
    if (sock.endPacket() != 1) {
        setError("UDP send failed for IKE_SA_INIT");
        return false;
    }
    _txCount++;
    _state = SwuState::SA_INIT_SENT;
    _lastActivityMs = millis();
    char d[64];
    snprintf(d, sizeof(d), "SA_INIT sent (DH-14) to :%u", _remotePort);
    setDiag(d);
    return true;
}

void SwuIkeClient::stop() {
    _autoReconnect = false;
    _udp500.stop();
    _udp4500.stop();
    _state = SwuState::IDLE;
    _innerIp = IPAddress(0, 0, 0, 0);
    _pcscfIp = IPAddress(0, 0, 0, 0);
    _lastError[0] = '\0';
}

void SwuIkeClient::handleIncomingPacket(const uint8_t *buf, size_t len) {
    if (len == 1 && buf[0] == 0xFF) return;
    _rxCount++;

    if (_remotePort == IKE_PORT_NATT && len >= 4 &&
        buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0) {
        buf += 4;
        len -= 4;
    }
    if (len < 28) return;

    uint8_t nextPayload = buf[16];
    uint8_t exchangeType = buf[18];
    uint32_t msgId = getBe32(buf + 20);

    // Always verify initiator SPI matches our active SA so stale sessions on UDP/4500
    // can never corrupt _spiR or trigger false DPD failures.
    if (memcmp(buf, _spiI, 8) != 0) {
        return;
    }
    if (_state == SwuState::SA_INIT_SENT && exchangeType == kExchSaInit) {
        memcpy(_spiR, buf + 8, 8);
    } else if (memcmp(buf + 8, _spiR, 8) != 0) {
        return;
    }

    char rxDiag[64];
    snprintf(rxDiag, sizeof(rxDiag), "RX exch=%u next=%u len=%u",
             exchangeType, nextPayload, static_cast<unsigned>(len));
    setDiag(rxDiag);

    if (_state == SwuState::SA_INIT_SENT && exchangeType == kExchSaInit) {
        if (nextPayload == kPayloadNotify && len >= 36) {
            uint16_t notifyType = getBe16(buf + 34);
            char err[80];
            snprintf(err, sizeof(err), "ePDG IKE_SA_INIT NOTIFY=%u", notifyType);
            setError(err);
            return;
        }

        size_t pos = 28;
        uint8_t pType = nextPayload;
        uint8_t peerKe[256] = {0};
        size_t peerKeLen = 0;
        while (pType != kPayloadNone && pos + 4 <= len) {
            uint8_t nextP = buf[pos];
            uint16_t pLen = getBe16(buf + pos + 2);
            if (pLen < 4 || pos + pLen > len) break;

            if (pType == kPayloadSa && pLen > 4) {
                parseSelectedSa(buf + pos + 4, pLen - 4);
            } else if (pType == kPayloadKe && pLen > 8) {
                peerKeLen = pLen - 8;
                if (peerKeLen <= sizeof(peerKe)) {
                    memcpy(peerKe, buf + pos + 8, peerKeLen);
                }
            } else if (pType == kPayloadNonce && pLen > 4) {
                _nrLen = pLen - 4;
                if (_nrLen > sizeof(_nr)) _nrLen = sizeof(_nr);
                memcpy(_nr, buf + pos + 4, _nrLen);
            }
            pos += pLen;
            pType = nextP;
        }

        if (peerKeLen == 256 && _nrLen > 0) {
            uint8_t shared[256];
            if (computeDh14Shared(peerKe, peerKeLen, shared) && deriveIkeKeys(shared, sizeof(shared))) {
                _state = SwuState::SA_INIT_OK;
                _remotePort = IKE_PORT_NATT;
                // Automatically advance to encrypted IKE_AUTH on UDP/4500!
                sendIkeAuthInit();
                return;
            }
        }
        setError("IKE_SA_INIT missing DH-14 KE or Nonce");
        return;
    }

    if (exchangeType == kExchIkeAuth && nextPayload == kPayloadSk) {
        uint8_t innerNext = 0;
        uint8_t plain[1024];
        size_t plainLen = 0;
        if (decryptSkPayload(buf, len, innerNext, plain, sizeof(plain), plainLen)) {
            handleIkeAuthReply(plain, plainLen, innerNext);
        } else {
            char err[96];
            uint16_t skL = (len >= 32) ? getBe16(buf + 30) : 0;
            snprintf(err, sizeof(err), "AUTH dec fail len=%u sk=%u nr=%u tr=%u",
                     static_cast<unsigned>(len), skL,
                     static_cast<unsigned>(_nrLen), _keys.integTrunc);
            setError(err);
        }
        return;
    }

    // Respond to IKEv2 INFORMATIONAL (exch=37, e.g. DPD keepalive) requests.
    // RFC 7296 §3.1: original IKE SA initiator MUST keep I-flag (0x08) set even on responses -> 0x28.
    if (exchangeType == 37 && nextPayload == kPayloadSk && len >= 28) {
        uint8_t flags = buf[19];
        uint32_t reqMsgId = getBe32(buf + 20);
        if ((flags & 0x20) == 0) { // Request (not already a Response)
            uint8_t innerNext = 0;
            uint8_t plain[128];
            size_t plainLen = 0;
            if (decryptSkPayload(buf, len, innerNext, plain, sizeof(plain), plainLen)) {
                _lastRxMs = millis();
                static const uint8_t kEmpty[1] = {0};
                encryptAndSendIke(37, 0x28, reqMsgId, kPayloadNone, kEmpty, 0);
                if (innerNext == 42) { // IKEv2 Delete payload
                    setError("Watchdog: ePDG closed the security association");
                    return;
                }
                char d[64];
                snprintf(d, sizeof(d), "DPD reply 0x28 id=%lu in=%u len=%u",
                         static_cast<unsigned long>(reqMsgId), innerNext, static_cast<unsigned>(plainLen));
                setDiag(d);
            } else {
                char d[64];
                snprintf(d, sizeof(d), "DPD dec fail fl=%02X id=%lu len=%u",
                         flags, static_cast<unsigned long>(reqMsgId), static_cast<unsigned>(len));
                setDiag(d);
            }
        } else {
            uint8_t innerNext = 0;
            uint8_t plain[128];
            size_t plainLen = 0;
            if (_dpdPending && reqMsgId == _msgId &&
                decryptSkPayload(buf, len, innerNext, plain, sizeof(plain), plainLen)) {
                _dpdPending = false;
                _lastRxMs = millis();
                setDiag("Watchdog: ePDG answered DPD");
            }
        }
    }
}

void SwuIkeClient::poll() {
    if (_state == SwuState::IDLE || _state == SwuState::ERROR) return;
    if (WiFi.status() != WL_CONNECTED) {
        setError("Watchdog: Wi-Fi disconnected");
        return;
    }

    int pktSize500 = _udp500.parsePacket();
    if (pktSize500 > 0) {
        static uint8_t buf[1600];
        int n = _udp500.read(buf, sizeof(buf));
        if (n > 0) {
            _lastActivityMs = millis();
            handleIncomingPacket(buf, static_cast<size_t>(n));
        }
    }
    int pktSize4500 = _udp4500.parsePacket();
    if (pktSize4500 > 0) {
        static uint8_t buf[1600];
        int n = _udp4500.read(buf, sizeof(buf));
        if (n > 1) {
            _lastActivityMs = millis();
            bool isNonEsp = (n >= 4 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0);
            if (!isNonEsp && _state == SwuState::TUNNEL_UP) {
                _rxCount++;
                handleIncomingEspPacket(buf, static_cast<size_t>(n));
            } else {
                handleIncomingPacket(buf, static_cast<size_t>(n));
            }
        }
    }

    uint32_t now = millis();
    if (_state == SwuState::SA_INIT_SENT && (now - _lastActivityMs) > 3500) {
        if (_retries < 2) {
            _retries++;
            WiFiUDP &sock = (_remotePort == IKE_PORT_NATT) ? _udp4500 : _udp500;
            sock.beginPacket(_epdgIp, _remotePort);
            sock.write(_lastInitMsg, _lastInitLen);
            sock.endPacket();
            _txCount++;
            _lastActivityMs = now;
        } else {
            setError("Timeout waiting for IKE_SA_INIT from ePDG");
        }
    } else if (_state == SwuState::IKE_AUTH_WAIT_EAP && (now - _lastActivityMs) > 4000) {
        if (_retries < 2) {
            _retries++;
            if (_retries == 1) {
                setDiag("Retry AUTH1 on UDP/4500");
                sendIkeAuthInit();
            } else {
                // Diagnostic fallback: try port 500 if UDP/4500 NAT-T is dropped upstream.
                setDiag("Retry AUTH1 (port 500 check)");
                _remotePort = IKE_PORT_INIT;
                sendIkeAuthInit();
            }
        } else {
            setError("Timeout waiting for IKE_AUTH response from ePDG");
        }
    } else if ((_state == SwuState::IKE_AUTH_SEND_RES ||
                _state == SwuState::IKE_AUTH_SEND_FINAL) &&
               (now - _lastActivityMs) > 10000) {
        setError("Timeout waiting for IKE_AUTH response from ePDG");
    } else if (_state == SwuState::TUNNEL_UP) {
        if (_dpdPending && now - _dpdSentMs >= 15000) {
            setError("Watchdog: ePDG DPD timeout");
            return;
        }
        if (!_dpdPending && now - _lastRxMs >= 45000) {
            static const uint8_t empty = 0;
            if (!encryptAndSendIke(37, kFlagsInitiator, ++_msgId, kPayloadNone, &empty, 0)) {
                setError("Watchdog: could not send DPD");
                return;
            }
            _dpdPending = true;
            _dpdSentMs = now;
        }
        if (now - _lastKeepaliveMs > 20000) {
            sendNatKeepalive();
            _lastKeepaliveMs = now;
        }
    }
}
