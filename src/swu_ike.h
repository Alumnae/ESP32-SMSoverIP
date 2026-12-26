#pragma once

#include <Arduino.h>
#include <IPAddress.h>
#include <WiFiUdp.h>

#include "carrier_profiles.h"
#include "sim_iso7816.h"

enum class SwuState : uint8_t {
    IDLE = 0,
    DNS_RESOLVING,
    SA_INIT_SENT,
    SA_INIT_OK,
    IKE_AUTH_WAIT_EAP,
    IKE_AUTH_SEND_RES,
    IKE_AUTH_SEND_FINAL,
    TUNNEL_UP,
    ERROR
};

struct SwuKeys {
    uint8_t skD[64] = {0};
    uint8_t skAi[64] = {0};
    uint8_t skAr[64] = {0};
    uint8_t skEi[32] = {0};
    uint8_t skEr[32] = {0};
    uint8_t skPi[64] = {0};
    uint8_t skPr[64] = {0};

    // Selected IKE SA proposal parameters.
    uint16_t encrAlg = 12;     // AES-CBC
    uint16_t encrKeyLen = 32;  // 32 bytes (256-bit) or 16 bytes (128-bit)
    uint16_t prfAlg = 5;       // 7=HMAC-SHA2-512, 5=HMAC-SHA256, 2=HMAC-SHA1
    uint16_t integAlg = 12;    // 14=HMAC-SHA2-512-256, 12=HMAC-SHA256-128, 2=HMAC-SHA1-96
    uint16_t integKeyLen = 32; // 64 for SHA512, 32 for SHA256, 20 for SHA1
    uint16_t integTrunc = 16;  // 32 for SHA512-256, 16 for SHA256-128, 12 for SHA1-96
    uint16_t dhGroup = 14;

    // EAP-AKA derived keys (RFC 4187).
    uint8_t kEncr[16] = {0};
    uint8_t kAut[16] = {0};
    uint8_t msk[64] = {0};

    // Child SA (ESP) keys and SPIs.
    uint16_t espEncrKeyLen = 32;
    uint16_t espIntegAlg = 12;
    uint16_t espIntegKeyLen = 32;
    uint16_t espIntegTrunc = 16;
    uint8_t espEncrIn[32] = {0};
    uint8_t espIntegIn[64] = {0};
    uint8_t espEncrOut[32] = {0};
    uint8_t espIntegOut[64] = {0};
    uint32_t espSpiIn = 0;
    uint32_t espSpiOut = 0;
    uint32_t espSeqOut = 1;
};

class SwuIkeClient {
public:
    SwuIkeClient(SimIso7816 &sim);

    bool start(const SimIdentity &id, const char *epdgOverride = nullptr, uint16_t initPort = 500,
               const CarrierProfile *profile = nullptr);
    void stop();
    void poll();

    SwuState state() const { return _state; }
    const char *stateName() const;
    const char *epdgFqdn() const { return _epdgFqdn; }
    const IPAddress &epdgIp() const { return _epdgIp; }
    const IPAddress &innerIp() const { return _innerIp; }
    const IPAddress &pcscfIp() const { return _pcscfIp; }
    const char *lastError() const { return _lastError; }
    const char *diagInfo() const { return _diagInfo; }
    const char *diagHistory() const { return _diagHistory; }
    bool diagHistoryFull() const { return _diagHistoryFull; }
    void clearDiagHistory() {
        _diagInfo[0] = _diagHistory[0] = '\0';
        _diagHistoryLength = 0;
        _diagHistoryFull = false;
    }
    uint32_t rxCount() const { return _rxCount; }
    uint32_t txCount() const { return _txCount; }

    // RFC 7296 / 3GPP crypto helpers.
    static bool hmacSha512(const uint8_t *key, size_t keyLen,
                           const uint8_t *data, size_t dataLen,
                           uint8_t out[64]);
    static bool hmacSha256(const uint8_t *key, size_t keyLen,
                           const uint8_t *data, size_t dataLen,
                           uint8_t out[32]);
    static bool hmacSha1(const uint8_t *key, size_t keyLen,
                         const uint8_t *data, size_t dataLen,
                         uint8_t out[20]);
    bool prf(const uint8_t *key, size_t keyLen,
             const uint8_t *data, size_t dataLen,
             uint8_t *out, size_t &outLen) const;
    bool prfPlus(const uint8_t *key, size_t keyLen,
                 const uint8_t *seed, size_t seedLen,
                 uint8_t *out, size_t outLen) const;
    bool integHash(const uint8_t *key, size_t keyLen,
                   const uint8_t *data, size_t dataLen,
                   uint8_t *outTrunc) const;

    // DH Group 14 (MODP-2048) & Group 16 (MODP-4096, RFC 3526).
    bool generateDh14Keypair();
    bool computeDh14Shared(const uint8_t *peerPub, size_t peerPubLen, uint8_t sharedOut[256]);
    bool generateDh16Keypair();
    bool computeDh16Shared(const uint8_t *peerPub, size_t peerPubLen, uint8_t sharedOut[512]);
    bool deriveIkeKeys(const uint8_t *sharedSecret, size_t secretLen);
    bool deriveChildSaKeys();

    // EAP-AKA (RFC 4187).
    static bool deriveEapAkaKeys(const char *identity, const uint8_t ck[16], const uint8_t ik[16],
                                 uint8_t kEncr[16], uint8_t kAut[16], uint8_t msk[64]);
    static bool verifyEapAkaMac(const uint8_t *packet, size_t len, const uint8_t kAut[16]);
    static size_t buildEapAkaSyncFailure(uint8_t identifier, const uint8_t auts[14], uint8_t out[24]);
    static size_t buildEapAkaChallengeResp(uint8_t identifier, const uint8_t *res, size_t resLen,
                                           const uint8_t kAut[16], uint8_t *out, size_t outMax);

    // IKEv2 AUTH method 2 (RFC 7296 §2.15/§2.16).
    bool computeSharedKeyAuth(const uint8_t *ikeInitMsg, size_t ikeInitLen,
                              const uint8_t *nonce, size_t nonceLen,
                              const uint8_t *skP, size_t skPLen,
                              const uint8_t *idPayloadBody, size_t idLen,
                              uint8_t *out, size_t &outLen) const;

    // Build IKE_SA_INIT.
    size_t buildSaInitPacket(uint8_t *out, size_t outMax);

    // Encrypt/decrypt IKEv2 SK payload (AES-CBC + HMAC).
    bool encryptAndSendIke(uint8_t exchangeType, uint8_t flags, uint32_t msgId,
                           uint8_t innerNextPayload, const uint8_t *plain, size_t plainLen);
    bool decryptSkPayload(const uint8_t *ikePkt, size_t ikeLen,
                          uint8_t &innerNextPayload,
                          uint8_t *plainOut, size_t plainMax, size_t &plainLen) const;

    // Handle EAP-AKA challenge via physical SIM.
    bool processEapAkaChallenge(const uint8_t *eapPayload, size_t len, SimAuthResult &authOut);

    // Wrap an inner IPv4 packet into NAT-T UDP/4500 ESP packet (RFC 4303 / 3948).
    bool sendEspInnerPacket(const uint8_t *ipPacket, size_t len);
    bool sendEspInnerUdp(const IPAddress &dstIp, uint16_t dstPort, uint16_t srcPort,
                         const uint8_t *payload, size_t payloadLen);

    using InnerPacketCallback = void (*)(const uint8_t *ipPacket, size_t len);
    void setInnerPacketCallback(InnerPacketCallback cb) { _innerCb = cb; }
    void appendDiag(const char *msg) { setDiag(msg); }
    bool wantsAutoReconnect() const { return _autoReconnect; }
    void requestReconnect(const char *reason) { if (_autoReconnect) setError(reason); }
    uint32_t lastRxMs() const { return _lastRxMs; }

private:
    SimIso7816 &_sim;
    SimIdentity _id;
    CarrierProfile _profile;
    WiFiUDP _udp500;
    WiFiUDP _udp4500;

    SwuState _state = SwuState::IDLE;
    char _epdgFqdn[80] = {0};
    IPAddress _epdgIp;
    IPAddress _innerIp;
    IPAddress _pcscfIp;
    char _lastError[96] = {0};
    char _diagInfo[384] = {0};
    char _diagHistory[32 * 1024] = {0};
    size_t _diagHistoryLength = 0;
    bool _diagHistoryFull = false;

    uint8_t _spiI[8] = {0};
    uint8_t _spiR[8] = {0};
    uint32_t _msgId = 0;
    uint8_t _ni[16] = {0}; // Matches iPhone 16-byte nonce from spusu_vowifi.pcap
    uint8_t _nr[256] = {0}; // RFC 7296: nonce 16..256 bytes (some ePDGs send >64B)
    size_t _nrLen = 0;
    uint8_t _dhPriv[32] = {0};
    uint8_t _dhPub[512] = {0};
    size_t _dhKeyLen = 256;
    bool _isTimCarrier = false;
    bool _dhReady = false;
    uint8_t _lastInitMsg[1024] = {0};
    size_t _lastInitLen = 0;
    uint8_t _idiBody[128] = {0};
    size_t _idiBodyLen = 0;

    uint32_t _lastActivityMs = 0;
    uint32_t _lastRxMs = 0;
    uint32_t _dpdSentMs = 0;
    bool _dpdPending = false;
    uint32_t _lastKeepaliveMs = 0;
    bool _autoReconnect = false;
    uint32_t _txCount = 0;
    uint32_t _rxCount = 0;
    uint8_t _retries = 0;
    uint16_t _localPort = 4500;
    uint16_t _remotePort = 500;

    SwuKeys _keys;

    void setError(const char *msg);
    void setDiag(const char *msg);
    void sendNatKeepalive();
    void handleIncomingPacket(const uint8_t *buf, size_t len);
    void handleIncomingEspPacket(const uint8_t *buf, size_t len);
    void parseSelectedChildSa(const uint8_t *saBody, size_t len);
    void parseSelectedSa(const uint8_t *saBody, size_t len);
    InnerPacketCallback _innerCb = nullptr;
    uint16_t _ipId = 1;
    bool sendIkeAuthInit();
    void handleIkeAuthReply(const uint8_t *plain, size_t plainLen, uint8_t firstPayload);
    void writeIkeHeader(uint8_t *buf, uint8_t nextPayload, uint8_t exchangeType,
                        uint8_t flags, uint32_t msgId, uint32_t totalLen);
    bool buildNatHash(const IPAddress &ip, uint16_t port, uint8_t out[20]) const;
};
