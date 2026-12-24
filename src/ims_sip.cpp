#include "ims_sip.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <Preferences.h>

#include "esp_system.h"
#include "mbedtls/md.h"

namespace {

bool validSipImei(const char *imei) {
    return strlen(imei) == 15 && strspn(imei, "0123456789") == 15;
}

void bytesToLowerHex(const uint8_t *in, size_t len, char *out) {
    static const char *kHex = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = kHex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

bool hashHex(mbedtls_md_type_t type, const uint8_t *data, size_t len, char *outHex, size_t outMax) {
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(type);
    if (!info) return false;
    uint8_t digest[32];
    size_t dLen = mbedtls_md_get_size(info);
    if (outMax < dLen * 2 + 1) return false;
    if (mbedtls_md(info, data, len, digest) != 0) return false;
    bytesToLowerHex(digest, dLen, outHex);
    return true;
}

} // namespace

ImsSipClient::ImsSipClient(SmsCallback cb) : _cb(cb) {}

void ImsSipClient::loadSipImei() {
    Preferences prefs;
    if (!prefs.begin("ims", true)) return;
    const String imei = prefs.getString("sip_imei", "");
    if (validSipImei(imei.c_str())) memcpy(_sipImei, imei.c_str(), sizeof(_sipImei));
}

bool ImsSipClient::saveSipImei(const char *imei) {
    if (*imei && !validSipImei(imei)) return false;
    Preferences prefs;
    if (!prefs.begin("ims")) return false;
    const bool saved = *imei ? prefs.putString("sip_imei", imei) > 0
                             : (!prefs.isKey("sip_imei") || prefs.remove("sip_imei"));
    if (saved) snprintf(_sipImei, sizeof(_sipImei), "%s", imei);
    return saved;
}

void ImsSipClient::setCarrierProfile(const CarrierProfile &profile) {
    // Restrict config-file tokens so profile text cannot inject SIP headers.
    auto copyToken = [](char *dst, size_t cap, const char *src, const char *fallback) {
        size_t n = 0;
        if (src) for (; src[n] && n + 1 < cap; ++n) {
            char c = src[n];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-')) break;
            dst[n] = c;
        }
        dst[n] = '\0';
        if (n == 0) snprintf(dst, cap, "%s", fallback);
    };
    size_t n = 0;
    for (; profile.paniNodeId[n] && n < 12; ++n) {
        char c = profile.paniNodeId[n];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) break;
        _paniNodeId[n] = c;
    }
    _paniNodeId[n] = '\0';
    if (n != 12) snprintf(_paniNodeId, sizeof(_paniNodeId), "001122334455");
    copyToken(_securityClientAlg, sizeof(_securityClientAlg), profile.securityClientAlg, "hmac-sha-1-96");
    copyToken(_securityClientEalg, sizeof(_securityClientEalg), profile.securityClientEalg, "aes-cbc");
    bool safeUri = strncasecmp(profile.smsTargetUri, "sip:", 4) == 0 ||
                   strncasecmp(profile.smsTargetUri, "sips:", 5) == 0 ||
                   strncasecmp(profile.smsTargetUri, "tel:", 4) == 0;
    size_t uriLen = safeUri ? strnlen(profile.smsTargetUri, sizeof(profile.smsTargetUri)) : 0;
    for (size_t i = 0; i < uriLen; ++i) {
        char c = profile.smsTargetUri[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || strchr("+@.:;=_-", c))) {
            uriLen = 0;
            break;
        }
    }
    if (uriLen > 0 && uriLen < sizeof(_smsTargetUri)) {
        memcpy(_smsTargetUri, profile.smsTargetUri, uriLen);
        _smsTargetUri[uriLen] = '\0';
    } else {
        _smsTargetUri[0] = '\0';
    }
    _useSecAgree = profile.secAgreeOnInitialRegister;
}

void ImsSipClient::ensureCallId(const char *localIp) {
    if (_callId[0] != '\0') return;
    uint32_t r = esp_random();
    _fromTag = esp_random();
    snprintf(_callId, sizeof(_callId), "%08lx@%s",
             static_cast<unsigned long>(r), localIp ? localIp : "esp32");
}

bool ImsSipClient::extractHeaderValue(const char *msg, const char *name, char *out, size_t outMax) {
    if (!msg || !name || !out || outMax == 0) return false;
    out[0] = '\0';
    size_t nameLen = strlen(name);
    const char *p = msg;
    while (*p) {
        if (strncasecmp(p, name, nameLen) == 0 && p[nameLen] == ':') {
            p += nameLen + 1;
            while (*p == ' ' || *p == '\t') p++;
            size_t pos = 0;
            while (*p && *p != '\r' && *p != '\n' && pos + 1 < outMax) {
                out[pos++] = *p++;
            }
            out[pos] = '\0';
            return true;
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

bool ImsSipClient::extractQuotedParam(const char *hdr, const char *key, char *out, size_t outMax) {
    if (!hdr || !key || !out || outMax == 0) return false;
    out[0] = '\0';
    char pattern[32];
    snprintf(pattern, sizeof(pattern), "%s=", key);
    const char *p = strstr(hdr, pattern);
    if (!p) return false;
    p += strlen(pattern);
    bool quoted = (*p == '"');
    if (quoted) p++;
    size_t pos = 0;
    while (*p && pos + 1 < outMax) {
        if (quoted && *p == '"') break;
        if (!quoted && (*p == ',' || *p == ' ' || *p == ';')) break;
        out[pos++] = *p++;
    }
    out[pos] = '\0';
    return pos > 0;
}

bool ImsSipClient::computeDigestResponse(const SipAuthChallenge &ch,
                                         const char *username,
                                         const char *method,
                                         const char *uri,
                                         const uint8_t *resBinary, size_t resLen,
                                         const uint8_t *body, size_t bodyLen,
                                         const char *cnonce,
                                         uint32_t nc,
                                         bool isAutsSync,
                                         char *outHex, size_t outMax,
                                         const char *&outQop) {
    outQop = "";
    if (!username || !method || !uri || !outHex) return false;

    const char *alg = ch.algorithm[0] ? ch.algorithm : "MD5";
    bool isSha256 = (strcasecmp(alg, "SHA-256") == 0 || strcasecmp(alg, "SHA-256-sess") == 0);
    bool isSess = (strcasecmp(alg, "MD5-sess") == 0 || strcasecmp(alg, "SHA-256-sess") == 0);
    mbedtls_md_type_t mdType = isSha256 ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_MD5;

    // Select qop: prefer auth, fallback to auth-int (RFC 7616).
    if (strstr(ch.qop, "auth-int") && !strstr(ch.qop, "auth,") && strcmp(ch.qop, "auth") != 0) {
        outQop = "auth-int";
    } else if (strstr(ch.qop, "auth")) {
        outQop = "auth";
    }

    // HA1 = H(username:realm:<RAW binary RES>) (RFC 3310: empty password on AUTS sync).
    uint8_t a1[320];
    int prefixLen = snprintf(reinterpret_cast<char *>(a1), sizeof(a1), "%s:%s:", username, ch.realm);
    if (prefixLen < 0) return false;
    size_t a1Len = static_cast<size_t>(prefixLen);
    if (!isAutsSync && resBinary && resLen > 0) {
        if (a1Len + resLen > sizeof(a1)) return false;
        memcpy(a1 + a1Len, resBinary, resLen);
        a1Len += resLen;
    }

    char ha1[65];
    if (!hashHex(mdType, a1, a1Len, ha1, sizeof(ha1))) return false;
    if (isSess) {
        char sess[320];
        int sLen = snprintf(sess, sizeof(sess), "%s:%s:%s", ha1, ch.nonce, cnonce ? cnonce : "");
        if (sLen < 0 || !hashHex(mdType, reinterpret_cast<const uint8_t *>(sess), sLen, ha1, sizeof(ha1))) {
            return false;
        }
    }

    // HA2
    char ha2[65];
    char a2[320];
    int a2Len = 0;
    if (strcmp(outQop, "auth-int") == 0) {
        char bodyHash[65];
        if (!hashHex(mdType, body ? body : reinterpret_cast<const uint8_t *>(""), bodyLen,
                     bodyHash, sizeof(bodyHash))) {
            return false;
        }
        a2Len = snprintf(a2, sizeof(a2), "%s:%s:%s", method, uri, bodyHash);
    } else {
        a2Len = snprintf(a2, sizeof(a2), "%s:%s", method, uri);
    }
    if (a2Len < 0 || !hashHex(mdType, reinterpret_cast<const uint8_t *>(a2), a2Len, ha2, sizeof(ha2))) {
        return false;
    }

    // Response
    char finalIn[384];
    int fLen = 0;
    if (outQop[0] != '\0') {
        char ncStr[16];
        snprintf(ncStr, sizeof(ncStr), "%08lx", static_cast<unsigned long>(nc));
        fLen = snprintf(finalIn, sizeof(finalIn), "%s:%s:%s:%s:%s:%s",
                        ha1, ch.nonce, ncStr, cnonce ? cnonce : "", outQop, ha2);
    } else {
        fLen = snprintf(finalIn, sizeof(finalIn), "%s:%s:%s", ha1, ch.nonce, ha2);
    }
    if (fLen < 0) return false;
    return hashHex(mdType, reinterpret_cast<const uint8_t *>(finalIn), fLen, outHex, outMax);
}

size_t ImsSipClient::buildRegister(const SimIdentity &id, const char *localIp,
                                   const SipAuthChallenge *auth, const char *authResponseHex,
                                   const char *autsBase64,
                                   const char *cnonce, uint32_t nc,
                                   char *out, size_t outMax) {
    if (!out || outMax < 512) return 0;
    ensureCallId(localIp);
    uint32_t branch = esp_random();
    uint32_t cseq = _cseq++;

    char impu[128];
    snprintf(impu, sizeof(impu), "sip:%s@%s", id.imsi, id.imsDomain);

    char authHdr[512] = {0};
    if (auth && auth->valid) {
        const char *alg = auth->algorithm[0] ? auth->algorithm : "AKAv1-MD5";
        char opaquePart[96] = {0};
        if (auth->opaque[0] != '\0') {
            snprintf(opaquePart, sizeof(opaquePart), ", opaque=\"%s\"", auth->opaque);
        }
        if (autsBase64 && autsBase64[0] != '\0') {
            snprintf(authHdr, sizeof(authHdr),
                     "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                     "uri=\"sip:%s\", response=\"%s\", algorithm=%s%s, auts=\"%s\"\r\n",
                     impu + 4, auth->realm, auth->nonce, id.imsDomain,
                     authResponseHex ? authResponseHex : "", alg, opaquePart, autsBase64);
        } else if (strstr(auth->qop, "auth") && cnonce && cnonce[0] != '\0') {
            snprintf(authHdr, sizeof(authHdr),
                     "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                     "uri=\"sip:%s\", response=\"%s\", algorithm=%s%s, qop=auth, nc=%08lx, cnonce=\"%s\"\r\n",
                     impu + 4, auth->realm, auth->nonce, id.imsDomain,
                     authResponseHex ? authResponseHex : "", alg, opaquePart,
                     static_cast<unsigned long>(nc), cnonce);
        } else {
            snprintf(authHdr, sizeof(authHdr),
                     "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                     "uri=\"sip:%s\", response=\"%s\", algorithm=%s%s\r\n",
                     impu + 4, auth->realm, auth->nonce, id.imsDomain,
                     authResponseHex ? authResponseHex : "", alg, opaquePart);
        }
    } else if (_useSecAgree) {
        // 3GPP TS 24.229 §5.1.1.2.1: initial REGISTER carries empty Digest Authorization with IMPI.
        snprintf(authHdr, sizeof(authHdr),
                 "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"\", "
                 "uri=\"sip:%s\", response=\"\", algorithm=AKAv1-MD5\r\n",
                 impu + 4, id.imsDomain, id.imsDomain);
    }

    char secHdrs[720] = {0};
    if (_useSecAgree) {
        char secVerifyPart[420] = {0};
        if (_securityVerify[0] != '\0') {
            snprintf(secVerifyPart, sizeof(secVerifyPart), "Security-Verify: %s\r\n", _securityVerify);
        }
        snprintf(secHdrs, sizeof(secHdrs),
                 "Require: sec-agree\r\n"
                 "Proxy-Require: sec-agree\r\n"
                 "Supported: path, sec-agree\r\n"
                 "Security-Client: ipsec-3gpp;prot=esp;mod=trans;alg=%s;ealg=%s;spi-c=%lu;spi-s=%lu;port-c=%u;port-s=%u\r\n"
                 "%s",
                 _securityClientAlg, _securityClientEalg,
                 static_cast<unsigned long>(_gmSpiC),
                 static_cast<unsigned long>(_gmSpiS),
                 _gmPortC, _gmPortS,
                 secVerifyPart);
    }

    char sipInstance[64] = {};
    if (_sipImei[0]) {
        // RFC 7254 uses a zero spare digit in the URN.
        snprintf(sipInstance, sizeof(sipInstance), ";+sip.instance=\"<urn:gsma:imei:%.8s-%.6s-0>\"",
                 _sipImei, _sipImei + 8);
    }
    int n = snprintf(out, outMax,
                     "REGISTER sip:%s SIP/2.0\r\n"
                     "v: SIP/2.0/UDP %s:5060;branch=z9hG4bK%08lx\r\n"
                     "Max-Forwards: 70\r\n"
                     "f: <%s>;tag=%08lx\r\n"
                     "t: <%s>\r\n"
                     "i: %s\r\n"
                     "CSeq: %lu REGISTER\r\n"
                     "%s"
                     "m: <sip:%s@%s:5060>%s;+g.3gpp.smsip;+g.3gpp.icsi-ref=\"urn%%3Aurn-7%%3A3gpp-service.ims.icsi.mmtel\"\r\n"
                     "Expires: 3600\r\n"
                     "P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=%s\r\n"
                     "%s"
                     "User-Agent: iPhone14,5\r\n"
                     "l: 0\r\n\r\n",
                     id.imsDomain,
                     localIp ? localIp : "0.0.0.0",
                     static_cast<unsigned long>(branch),
                     impu,
                     static_cast<unsigned long>(_fromTag),
                     impu,
                     _callId,
                     static_cast<unsigned long>(cseq),
                     secHdrs,
                     id.imsi,
                     localIp ? localIp : "0.0.0.0",
                     sipInstance,
                     _paniNodeId,
                     authHdr);
    return (n > 0 && static_cast<size_t>(n) < outMax) ? static_cast<size_t>(n) : 0;
}

size_t ImsSipClient::buildSmsMessage(const SimIdentity &id, const char *localIp,
                                     const uint8_t *rpData, size_t rpDataLen,
                                     uint8_t *out, size_t outMax) {
    if (!out || !rpData || rpDataLen == 0) return 0;
    ensureCallId(localIp);
    uint32_t branch = esp_random();
    uint32_t cseq = _cseq++;

    char routeHdr[160] = {0};
    if (_serviceRoute[0] != '\0') {
        snprintf(routeHdr, sizeof(routeHdr), "Route: %s\r\n", _serviceRoute);
    }

    char smsTarget[128] = {0};
    if (_smsTargetUri[0]) snprintf(smsTarget, sizeof(smsTarget), "%s", _smsTargetUri);
    else if (id.smsc[0]) {
        const char *serviceCentre = id.smsc;
        if (serviceCentre[0] == '0' && serviceCentre[1] == '0') {
            snprintf(smsTarget, sizeof(smsTarget), "sip:+%s@%s;user=phone", serviceCentre + 2, id.imsDomain);
        } else {
            snprintf(smsTarget, sizeof(smsTarget), "sip:%s@%s;user=phone", serviceCentre, id.imsDomain);
        }
    } else {
        snprintf(smsTarget, sizeof(smsTarget), "sip:smsc@%s", id.imsDomain);
    }

    char secHdrs[480] = {0};
    // A protected dialog request can claim sec-agree only after the P-CSCF
    // supplied a Security-Server offer and we retained it as Security-Verify.
    // Match the reference SMS runtime, which gates all three headers on this.
    if (_useSecAgree && _securityVerify[0] != '\0') {
        snprintf(secHdrs, sizeof(secHdrs),
                 "Require: sec-agree\r\n"
                 "Proxy-Require: sec-agree\r\n"
                 "Security-Verify: %s\r\n",
                 _securityVerify);
    }

    char header[1024];
    int hLen = snprintf(header, sizeof(header),
                        "MESSAGE %s SIP/2.0\r\n"
                        "Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK%08lx;rport\r\n"
                        "Max-Forwards: 70\r\n"
                        "%s"
                        "From: <sip:%s@%s>;tag=%08lx\r\n"
                        "To: <%s>\r\n"
                        "Call-ID: sms-%08lx@%s\r\n"
                        "CSeq: %lu MESSAGE\r\n"
                        "P-Preferred-Identity: <sip:%s@%s>\r\n"
                        "%s"
                        "P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=%s\r\n"
                        "Accept-Contact: *;+g.3gpp.smsip;require;explicit\r\n"
                        "Request-Disposition: no-fork\r\n"
                        "Content-Transfer-Encoding: binary\r\n"
                        "Content-Type: application/vnd.3gpp.sms\r\n"
                        "Content-Length: %u\r\n\r\n",
                        smsTarget,
                        localIp ? localIp : "0.0.0.0",
                        static_cast<unsigned long>(branch),
                        routeHdr,
                        id.imsi, id.imsDomain,
                        static_cast<unsigned long>(_fromTag),
                        smsTarget,
                        static_cast<unsigned long>(branch), localIp ? localIp : "esp32",
                        static_cast<unsigned long>(cseq),
                        id.imsi, id.imsDomain,
                        secHdrs,
                        _paniNodeId,
                        static_cast<unsigned>(rpDataLen));

    if (hLen <= 0 || static_cast<size_t>(hLen) + rpDataLen > outMax) return 0;
    memcpy(out, header, static_cast<size_t>(hLen));
    memcpy(out + hLen, rpData, rpDataLen);
    return static_cast<size_t>(hLen) + rpDataLen;
}

void ImsSipClient::handleSipResponse(const char *msg, SipAuthChallenge &challengeOut) {
    challengeOut = SipAuthChallenge{};
    if (!msg) return;

    if (strstr(msg, "SIP/2.0 200") == msg) {
        _registered = true;
        extractHeaderValue(msg, "Service-Route", _serviceRoute, sizeof(_serviceRoute));
        // Extract subscriber MSISDN from P-Associated-URI (3GPP TS 24.229).
        char pAssoc[256] = {0};
        if (extractHeaderValue(msg, "P-Associated-URI", pAssoc, sizeof(pAssoc))) {
            // Prefer tel:+... URI if present, else first sip:... URI with phone digits.
            const char *tel = strstr(pAssoc, "tel:");
            const char *p = tel ? (tel + 4) : pAssoc;
            if (!tel) {
                const char *sip = strstr(pAssoc, "sip:");
                if (sip) p = sip + 4;
            }
            size_t pos = 0;
            while (*p && *p != '@' && *p != '>' && *p != ';' && *p != ',' && pos + 1 < sizeof(_msisdn)) {
                if ((*p >= '0' && *p <= '9') || *p == '+') _msisdn[pos++] = *p;
                p++;
            }
            _msisdn[pos] = '\0';
        }
        Serial.printf("[IMS] REGISTER 200 OK (msisdn=%s)\n", _msisdn);
    } else if (strstr(msg, "SIP/2.0 401") == msg) {
        _registered = false;
        extractHeaderValue(msg, "Security-Server", _securityVerify, sizeof(_securityVerify));
        char wwwAuth[320];
        if (extractHeaderValue(msg, "WWW-Authenticate", wwwAuth, sizeof(wwwAuth))) {
            extractQuotedParam(wwwAuth, "realm", challengeOut.realm, sizeof(challengeOut.realm));
            extractQuotedParam(wwwAuth, "nonce", challengeOut.nonce, sizeof(challengeOut.nonce));
            extractQuotedParam(wwwAuth, "algorithm", challengeOut.algorithm, sizeof(challengeOut.algorithm));
            extractQuotedParam(wwwAuth, "qop", challengeOut.qop, sizeof(challengeOut.qop));
            extractQuotedParam(wwwAuth, "opaque", challengeOut.opaque, sizeof(challengeOut.opaque));
            challengeOut.valid = (challengeOut.nonce[0] != '\0');
            Serial.printf("[IMS] 401 Challenge realm=%s alg=%s\n",
                          challengeOut.realm, challengeOut.algorithm);
        }
    }
}

bool ImsSipClient::handleInboundMessage(const uint8_t *rawMsg, size_t len,
                                        DecodedSms &smsOut, uint8_t rpAckOut[2]) {
    if (!rawMsg || len < 16) return false;

    const uint8_t *sep = nullptr;
    for (size_t i = 0; i + 3 < len; ++i) {
        if (rawMsg[i] == '\r' && rawMsg[i + 1] == '\n' &&
            rawMsg[i + 2] == '\r' && rawMsg[i + 3] == '\n') {
            sep = rawMsg + i + 4;
            break;
        }
    }
    if (!sep) return false;

    size_t bodyLen = len - static_cast<size_t>(sep - rawMsg);
    if (!SmsTpdu::decodeRpDataMt(sep, bodyLen, smsOut)) return false;

    SmsTpdu::buildRpAckMo(smsOut.rpMsgRef, rpAckOut);
    if (_cb) _cb(smsOut);
    return true;
}

size_t ImsSipClient::buildMessage200Ok(const char *reqMsg, char *out, size_t outMax) {
    if (!reqMsg || !out || outMax < 256) return 0;
    char via[192], from[192], to[192], callId[128], cseq[64];
    if (!extractHeaderValue(reqMsg, "Via", via, sizeof(via)) ||
        !extractHeaderValue(reqMsg, "From", from, sizeof(from)) ||
        !extractHeaderValue(reqMsg, "To", to, sizeof(to)) ||
        !extractHeaderValue(reqMsg, "Call-ID", callId, sizeof(callId)) ||
        !extractHeaderValue(reqMsg, "CSeq", cseq, sizeof(cseq))) {
        return 0;
    }
    int n = snprintf(out, outMax,
                     "SIP/2.0 200 OK\r\n"
                     "Via: %s\r\n"
                     "From: %s\r\n"
                     "To: %s\r\n"
                     "Call-ID: %s\r\n"
                     "CSeq: %s\r\n"
                     "Content-Length: 0\r\n\r\n",
                     via, from, to, callId, cseq);
    return (n > 0 && static_cast<size_t>(n) < outMax) ? static_cast<size_t>(n) : 0;
}

size_t ImsSipClient::buildRpAckMessage(const SimIdentity &id, const char *localIp,
                                       const char *reqMsg, uint8_t rpMsgRef,
                                       uint8_t *out, size_t outMax) {
    if (!reqMsg || !out || outMax < 256) return 0;
    ensureCallId(localIp);

    char rawDst[192] = {0};
    if (!extractHeaderValue(reqMsg, "P-Asserted-Identity", rawDst, sizeof(rawDst))) {
        if (!extractHeaderValue(reqMsg, "From", rawDst, sizeof(rawDst))) return 0;
    }
    // Extract URI inside <...> or before ';'.
    char destUri[160] = {0};
    const char *lt = strchr(rawDst, '<');
    const char *gt = lt ? strchr(lt + 1, '>') : nullptr;
    if (lt && gt && gt > lt + 1) {
        size_t uLen = static_cast<size_t>(gt - (lt + 1));
        if (uLen >= sizeof(destUri)) uLen = sizeof(destUri) - 1;
        memcpy(destUri, lt + 1, uLen);
        destUri[uLen] = '\0';
    } else {
        size_t uLen = strcspn(rawDst, "; \t\r\n");
        if (uLen >= sizeof(destUri)) uLen = sizeof(destUri) - 1;
        memcpy(destUri, rawDst, uLen);
        destUri[uLen] = '\0';
    }
    if (destUri[0] == '\0') return 0;

    char inReplyTo[128] = {0};
    extractHeaderValue(reqMsg, "Call-ID", inReplyTo, sizeof(inReplyTo));

    char routeHdr[160] = {0};
    if (_serviceRoute[0] != '\0') {
        snprintf(routeHdr, sizeof(routeHdr), "Route: %s\r\n", _serviceRoute);
    }
    char replyHdr[160] = {0};
    if (inReplyTo[0] != '\0') {
        snprintf(replyHdr, sizeof(replyHdr), "In-Reply-To: %s\r\n", inReplyTo);
    }

    const uint8_t ackRpdu[6] = {0x02, rpMsgRef, 0x41, 0x02, 0x00, 0x00};
    uint32_t branch = esp_random();
    uint32_t cseq = _cseq++;

    char header[896];
    int hLen = snprintf(header, sizeof(header),
                        "MESSAGE %s SIP/2.0\r\n"
                        "Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK%08lx;rport\r\n"
                        "Max-Forwards: 70\r\n"
                        "%s"
                        "From: <sip:%s@%s>;tag=%08lx\r\n"
                        "To: <%s>\r\n"
                        "Call-ID: rpack-%08lx@%s\r\n"
                        "%s"
                        "CSeq: %lu MESSAGE\r\n"
                        "P-Preferred-Identity: <sip:%s@%s>\r\n"
                        "Content-Transfer-Encoding: binary\r\n"
                        "Content-Type: application/vnd.3gpp.sms\r\n"
                        "Content-Length: %u\r\n\r\n",
                        destUri,
                        localIp ? localIp : "0.0.0.0",
                        static_cast<unsigned long>(branch),
                        routeHdr,
                        id.imsi, id.imsDomain,
                        static_cast<unsigned long>(_fromTag),
                        destUri,
                        static_cast<unsigned long>(branch), localIp ? localIp : "esp32",
                        replyHdr,
                        static_cast<unsigned long>(cseq),
                        id.imsi, id.imsDomain,
                        static_cast<unsigned>(sizeof(ackRpdu)));

    if (hLen <= 0 || static_cast<size_t>(hLen) + sizeof(ackRpdu) > outMax) return 0;
    memcpy(out, header, static_cast<size_t>(hLen));
    memcpy(out + hLen, ackRpdu, sizeof(ackRpdu));
    return static_cast<size_t>(hLen) + sizeof(ackRpdu);
}

bool ImsSipClient::extractSipUri(const char *hdrValue, char *out, size_t outMax) {
    if (!hdrValue || !out || outMax < 4) return false;
    out[0] = '\0';
    const char *lt = strchr(hdrValue, '<');
    const char *gt = lt ? strchr(lt + 1, '>') : nullptr;
    if (lt && gt && gt > lt + 1) {
        size_t uLen = static_cast<size_t>(gt - (lt + 1));
        if (uLen >= outMax) uLen = outMax - 1;
        memcpy(out, lt + 1, uLen);
        out[uLen] = '\0';
        return true;
    }
    size_t uLen = strcspn(hdrValue, "; \t\r\n");
    if (uLen >= outMax) uLen = outMax - 1;
    memcpy(out, hdrValue, uLen);
    out[uLen] = '\0';
    return uLen > 0;
}

bool ImsSipClient::extractCallerNumber(const char *reqMsg, char *out, size_t outMax) {
    if (!reqMsg || !out || outMax < 4) return false;
    out[0] = '\0';
    char hdr[192] = {0};
    if (!extractHeaderValue(reqMsg, "P-Asserted-Identity", hdr, sizeof(hdr))) {
        if (!extractHeaderValue(reqMsg, "From", hdr, sizeof(hdr))) return false;
    }
    char uri[160] = {0};
    if (!extractSipUri(hdr, uri, sizeof(uri))) return false;
    const char *p = uri;
    if (strncasecmp(p, "sip:", 4) == 0) p += 4;
    else if (strncasecmp(p, "tel:", 4) == 0) p += 4;
    size_t n = strcspn(p, "@;>");
    if (n == 0) return false;
    if (n >= outMax) n = outMax - 1;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

size_t ImsSipClient::buildSimpleResponse(const char *reqMsg, int code, const char *reason,
                                         const char *localIp, bool withSdp,
                                         const char *toTag, char *out, size_t outMax) {
    if (!reqMsg || !reason || !out || outMax < 256) return 0;
    char via[192], from[192], to[192], callId[128], cseq[64];
    if (!extractHeaderValue(reqMsg, "Via", via, sizeof(via)) ||
        !extractHeaderValue(reqMsg, "From", from, sizeof(from)) ||
        !extractHeaderValue(reqMsg, "To", to, sizeof(to)) ||
        !extractHeaderValue(reqMsg, "Call-ID", callId, sizeof(callId)) ||
        !extractHeaderValue(reqMsg, "CSeq", cseq, sizeof(cseq))) {
        return 0;
    }
    char toFull[224];
    if (toTag && toTag[0] != '\0' && strstr(to, "tag=") == nullptr) {
        snprintf(toFull, sizeof(toFull), "%s;tag=%s", to, toTag);
    } else {
        snprintf(toFull, sizeof(toFull), "%s", to);
    }
    char sdp[512] = {0};
    size_t sdpLen = 0;
    if (withSdp) {
        const char *ip = (localIp && localIp[0]) ? localIp : "0.0.0.0";
        int s = snprintf(sdp, sizeof(sdp),
                         "v=0\r\n"
                         "o=- 1 1 IN IP4 %s\r\n"
                         "s=-\r\n"
                         "c=IN IP4 %s\r\n"
                         "b=AS:49\r\n"
                         "t=0 0\r\n"
                         "m=audio 40000 RTP/AVP 104 102 0 8 105 101\r\n"
                         "b=AS:49\r\n"
                         "b=RS:0\r\n"
                         "b=RR:0\r\n"
                         "a=rtpmap:104 AMR-WB/16000\r\n"
                         "a=fmtp:104 mode-change-capability=2;max-red=0\r\n"
                         "a=rtpmap:102 AMR/8000\r\n"
                         "a=fmtp:102 mode-change-capability=2;max-red=0\r\n"
                         "a=rtpmap:0 PCMU/8000\r\n"
                         "a=rtpmap:8 PCMA/8000\r\n"
                         "a=rtpmap:105 telephone-event/16000\r\n"
                         "a=rtpmap:101 telephone-event/8000\r\n"
                         "a=ptime:20\r\n"
                         "a=maxptime:240\r\n"
                         "a=sendrecv\r\n",
                         ip, ip);
        if (s > 0 && static_cast<size_t>(s) < sizeof(sdp)) sdpLen = static_cast<size_t>(s);
    }
    char contactHdr[128] = {0};
    if (withSdp || code == 180) {
        snprintf(contactHdr, sizeof(contactHdr), "Contact: <sip:%s:5060>\r\n",
                 (localIp && localIp[0]) ? localIp : "0.0.0.0");
    }
    int n = snprintf(out, outMax,
                     "SIP/2.0 %d %s\r\n"
                     "Via: %s\r\n"
                     "From: %s\r\n"
                     "To: %s\r\n"
                     "Call-ID: %s\r\n"
                     "CSeq: %s\r\n"
                     "%s"
                     "%s"
                     "Content-Length: %u\r\n\r\n%s",
                     code, reason, via, from, toFull, callId, cseq,
                     contactHdr,
                     withSdp ? "Content-Type: application/sdp\r\n" : "",
                     static_cast<unsigned>(sdpLen), sdp);
    return (n > 0 && static_cast<size_t>(n) < outMax) ? static_cast<size_t>(n) : 0;
}

size_t ImsSipClient::buildInvite(const SimIdentity &id, const char *localIp, const char *toNumber,
                                 char *callIdOut, size_t callIdMax,
                                 uint32_t &fromTagOut, uint32_t &cseqOut,
                                 char *out, size_t outMax) {
    if (!toNumber || !toNumber[0] || !out || outMax < 512) return 0;
    const char *ip = (localIp && localIp[0]) ? localIp : "0.0.0.0";
    uint32_t branch = esp_random();
    fromTagOut = esp_random();
    cseqOut = _cseq++;
    char cid[64];
    snprintf(cid, sizeof(cid), "call-%08lx@%s", static_cast<unsigned long>(branch), ip);
    if (callIdOut && callIdMax > 0) snprintf(callIdOut, callIdMax, "%s", cid);

    char numClean[32] = {0};
    if (toNumber[0] == '0' && toNumber[1] == '0') {
        snprintf(numClean, sizeof(numClean), "+%s", toNumber + 2);
    } else {
        snprintf(numClean, sizeof(numClean), "%s", toNumber);
    }

    char routeHdr[160] = {0};
    if (_serviceRoute[0] != '\0') snprintf(routeHdr, sizeof(routeHdr), "Route: %s\r\n", _serviceRoute);

    char sdp[448];
    int sdpLen = snprintf(sdp, sizeof(sdp),
                          "v=0\r\n"
                          "o=- 1 1 IN IP4 %s\r\n"
                          "s=-\r\n"
                          "c=IN IP4 %s\r\n"
                          "b=AS:49\r\n"
                          "t=0 0\r\n"
                          "m=audio 40000 RTP/AVP 104 102 0 8 101\r\n"
                          "a=rtpmap:104 AMR-WB/16000\r\n"
                          "a=fmtp:104 mode-change-capability=2;max-red=0\r\n"
                          "a=rtpmap:102 AMR/8000\r\n"
                          "a=fmtp:102 mode-change-capability=2;max-red=0\r\n"
                          "a=rtpmap:0 PCMU/8000\r\n"
                          "a=rtpmap:8 PCMA/8000\r\n"
                          "a=rtpmap:101 telephone-event/8000\r\n"
                          "a=ptime:20\r\n"
                          "a=sendrecv\r\n",
                          ip, ip);
    if (sdpLen <= 0 || static_cast<size_t>(sdpLen) >= sizeof(sdp)) return 0;

    // Compact RFC 3261 header forms keep INVITE safely under double-IPsec (Gm+SWu) MTU.
    int n = snprintf(out, outMax,
                     "INVITE sip:%s@%s;user=phone SIP/2.0\r\n"
                     "v: SIP/2.0/UDP %s:5060;branch=z9hG4bK%08lx\r\n"
                     "Max-Forwards: 70\r\n"
                     "%s"
                     "f: <sip:%s@%s>;tag=%08lx\r\n"
                     "t: <sip:%s@%s;user=phone>\r\n"
                     "i: %s\r\n"
                     "CSeq: %lu INVITE\r\n"
                     "m: <sip:%s@%s:5060>;+g.3gpp.icsi-ref=\"urn%%3Aurn-7%%3A3gpp-service.ims.icsi.mmtel\";audio\r\n"
                     "P-Preferred-Identity: <sip:%s@%s>\r\n"
                     "P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n"
                     "Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%%3Aurn-7%%3A3gpp-service.ims.icsi.mmtel\"\r\n"
                     "P-Access-Network-Info: IEEE-802.11;i-wlan-node-id=%s\r\n"
                     "%s%s"
                     "c: application/sdp\r\n"
                     "l: %d\r\n\r\n%s",
                     numClean, id.imsDomain,
                     ip, static_cast<unsigned long>(branch),
                     routeHdr,
                     _msisdn[0] ? _msisdn : id.imsi, id.imsDomain, static_cast<unsigned long>(fromTagOut),
                     numClean, id.imsDomain,
                     cid,
                     static_cast<unsigned long>(cseqOut),
                     id.imsi, ip,
                     _msisdn[0] ? _msisdn : id.imsi, id.imsDomain,
                     _paniNodeId,
                     _useSecAgree ? "Require: sec-agree\r\nProxy-Require: sec-agree\r\n" : "",
                     (_useSecAgree && _securityVerify[0]) ? (String("Security-Verify: ") + _securityVerify + "\r\n").c_str() : "",
                     sdpLen, sdp);
    return (n > 0 && static_cast<size_t>(n) < outMax) ? static_cast<size_t>(n) : 0;
}

size_t ImsSipClient::buildAck(const SimIdentity &id, const char *localIp, const char *reqUri,
                              const char *toHdr, const char *fromTag,
                              const char *callId, uint32_t cseqNum,
                              char *out, size_t outMax) {
    if (!reqUri || !toHdr || !callId || !out || outMax < 256) return 0;
    const char *ip = (localIp && localIp[0]) ? localIp : "0.0.0.0";
    uint32_t branch = esp_random();
    char routeHdr[160] = {0};
    if (_serviceRoute[0] != '\0') snprintf(routeHdr, sizeof(routeHdr), "Route: %s\r\n", _serviceRoute);
    int n = snprintf(out, outMax,
                     "ACK %s SIP/2.0\r\n"
                     "Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK%08lx;rport\r\n"
                     "Max-Forwards: 70\r\n"
                     "%s"
                     "From: <sip:%s@%s>;tag=%s\r\n"
                     "To: %s\r\n"
                     "Call-ID: %s\r\n"
                     "CSeq: %lu ACK\r\n"
                     "Content-Length: 0\r\n\r\n",
                     reqUri, ip, static_cast<unsigned long>(branch),
                     routeHdr,
                     id.imsi, id.imsDomain, fromTag ? fromTag : "0",
                     toHdr, callId, static_cast<unsigned long>(cseqNum));
    return (n > 0 && static_cast<size_t>(n) < outMax) ? static_cast<size_t>(n) : 0;
}

size_t ImsSipClient::buildBye(const SimIdentity &id, const char *localIp, const char *reqUri,
                              const char *toHdr, const char *fromHdr,
                              const char *callId, char *out, size_t outMax) {
    if (!reqUri || !toHdr || !fromHdr || !callId || !out || outMax < 256) return 0;
    const char *ip = (localIp && localIp[0]) ? localIp : "0.0.0.0";
    uint32_t branch = esp_random();
    uint32_t cseq = _cseq++;
    char routeHdr[160] = {0};
    if (_serviceRoute[0] != '\0') snprintf(routeHdr, sizeof(routeHdr), "Route: %s\r\n", _serviceRoute);
    int n = snprintf(out, outMax,
                     "BYE %s SIP/2.0\r\n"
                     "Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK%08lx;rport\r\n"
                     "Max-Forwards: 70\r\n"
                     "%s"
                     "From: %s\r\n"
                     "To: %s\r\n"
                     "Call-ID: %s\r\n"
                     "CSeq: %lu BYE\r\n"
                     "Content-Length: 0\r\n\r\n",
                     reqUri, ip, static_cast<unsigned long>(branch),
                     routeHdr,
                     fromHdr, toHdr, callId, static_cast<unsigned long>(cseq));
    return (n > 0 && static_cast<size_t>(n) < outMax) ? static_cast<size_t>(n) : 0;
}
