#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

#include "sim_iso7816.h"
#include "sms_tpdu.h"
#include "carrier_profiles.h"

struct SipAuthChallenge {
    bool valid = false;
    char realm[64] = {0};
    char nonce[128] = {0};
    char algorithm[24] = {0};
    char qop[24] = {0};
    char opaque[64] = {0};
};

class ImsSipClient {
public:
    using SmsCallback = void (*)(const DecodedSms &sms);

    ImsSipClient(SmsCallback cb = nullptr);

    void setCallback(SmsCallback cb) { _cb = cb; }
    void setCarrierProfile(const CarrierProfile &profile);
    const char *effectiveSmsc(const SimIdentity &id) const {
        return _smscOverride[0] ? _smscOverride : id.smsc;
    }
    void loadSipImei();
    bool saveSipImei(const char *imei);
    const char *sipImei() const { return _sipImei; }
    bool isRegistered() const { return _registered; }
    void resetRegistration() { _registered = false; _useSecAgree = false; _securityVerify[0] = '\0'; _serviceRoute[0] = '\0'; _callId[0] = '\0'; }
    void setUseSecAgree(bool on) { _useSecAgree = on; }
    bool useSecAgree() const { return _useSecAgree; }
    void setGmClientParams(uint32_t spiC, uint32_t spiS, uint16_t portC, uint16_t portS) {
        _gmSpiC = spiC; _gmSpiS = spiS; _gmPortC = portC; _gmPortS = portS;
    }
    uint16_t sigContactPort() const { return (_useSecAgree && _securityVerify[0] != '\0') ? _gmPortS : 5060; }

    // RFC 3310 / RFC 7616 IMS Digest AKA (ported from NekokoLPA2 ims_digest.dart).
    // Uses RAW binary RES octets as password; empty password when autsLen > 0.
    static bool computeDigestResponse(const SipAuthChallenge &ch,
                                      const char *username,
                                      const char *method,
                                      const char *uri,
                                      const uint8_t *resBinary, size_t resLen,
                                      const uint8_t *body, size_t bodyLen,
                                      const char *cnonce,
                                      uint32_t nc,
                                      bool isAutsSync,
                                      char *outHex, size_t outMax,
                                      const char *&outQop);

    // Build SIP REGISTER (no voice/SDP, declares +g.3gpp.smsip).
    size_t buildRegister(const SimIdentity &id, const char *localIp,
                         const SipAuthChallenge *auth, const char *authResponseHex,
                         const char *autsBase64,
                         const char *cnonce, uint32_t nc,
                         char *out, size_t outMax,
                         bool useTcp = false);
    size_t buildSubscribeReg(const SimIdentity &id, const char *localIp, char *out, size_t outMax);

    // Build SIP MESSAGE carrying binary RP-DATA (application/vnd.3gpp.sms).
    size_t buildSmsMessage(const SimIdentity &id, const char *localIp, const char *serviceCentre,
                           const uint8_t *rpData, size_t rpDataLen,
                           uint8_t *out, size_t outMax);

    // Parse a SIP response (handles 200 OK and 401 Unauthorized WWW-Authenticate).
    void handleSipResponse(const char *msg, SipAuthChallenge &challengeOut);

    // Parse an inbound SIP MESSAGE with application/vnd.3gpp.sms body.
    bool handleInboundMessage(const uint8_t *rawMsg, size_t len, DecodedSms &smsOut);

    // Build SIP/2.0 200 OK reply for an inbound SIP MESSAGE.
    static size_t buildMessage200Ok(const char *reqMsg, char *out, size_t outMax);

    // Build 3GPP TS 24.341 RP-ACK SIP MESSAGE addressed to inbound P-Asserted-Identity / From.
    size_t buildRpAckMessage(const SimIdentity &id, const char *localIp,
                             const char *reqMsg, uint8_t rpMsgRef, bool viaTcp,
                             uint8_t *out, size_t outMax);

    // Lightweight SIP voice call helpers (signaling only, no RTP audio needed).
    static bool extractHeaderValue(const char *msg, const char *name, char *out, size_t outMax);
    static bool extractCallerNumber(const char *reqMsg, char *out, size_t outMax);
    static bool extractSipUri(const char *hdrValue, char *out, size_t outMax);
    static size_t buildSimpleResponse(const char *reqMsg, int code, const char *reason,
                                      const char *localIp, bool withSdp,
                                      const char *toTag, char *out, size_t outMax,
                                      int8_t preferredPt = -1, bool isAmr = false,
                                      bool amrOctetAlign = true, uint16_t localPort = 5060);
    size_t buildInvite(const SimIdentity &id, const char *localIp, const char *toNumber,
                       char *callIdOut, size_t callIdMax,
                       uint32_t &fromTagOut, uint32_t &cseqOut,
                       char *out, size_t outMax, bool useTcp = false);
    size_t buildAck(const SimIdentity &id, const char *localIp, const char *reqUri,
                    const char *toHdr, const char *fromTag,
                    const char *callId, uint32_t cseqNum,
                    char *out, size_t outMax, bool useTcp = false);
    size_t buildBye(const SimIdentity &id, const char *localIp, const char *reqUri,
                    const char *toHdr, const char *fromHdr,
                    const char *callId, char *out, size_t outMax, bool useTcp = false);

    const char *serviceRoute() const { return _serviceRoute; }
    const char *securityVerify() const { return _securityVerify; }
    static bool readSecurityOffer(const char *msg, char *out, size_t outMax);
    void acceptSecurityOffer(const char *offer);
    const char *msisdn() const { return _msisdn; }

private:
    SmsCallback _cb = nullptr;
    bool _registered = false;
    bool _useSecAgree = false;
    uint32_t _gmSpiC = 123456;
    uint32_t _gmSpiS = 123457;
    uint16_t _gmPortC = 31100;
    uint16_t _gmPortS = 31200;
    uint32_t _cseq = 1;
    uint32_t _fromTag = 0;
    char _callId[48] = {0};
    char _serviceRoute[128] = {0};
    char _securityVerify[384] = {0};
    struct ReceivedSms {
        char callId[128] = {};
        char cseq[64] = {};
        uint32_t receivedAt = 0;
        uint8_t rpReference = 0;
        uint64_t deliveryFingerprint = 0;
    };
    ReceivedSms _recentSms[16];
    size_t _nextRecentSms = 0;
    char _msisdn[32] = {0};
    char _paniNodeId[13] = "001122334455";
    char _sipImei[16] = {};
    char _securityClientAlg[24] = "hmac-sha-1-96";
    char _securityClientEalg[24] = "aes-cbc";
    char _smsTargetUri[96] = {0};
    char _smscOverride[24] = {0};

    void ensureCallId(const char *localIp);
    static bool extractQuotedParam(const char *hdr, const char *key, char *out, size_t outMax);
};
