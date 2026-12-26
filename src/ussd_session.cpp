#include "ussd_session.h"

#include "ims_sip.h"
#include "esp_system.h"

namespace {
constexpr char kType[] = "application/vnd.3gpp.ussd+xml";

String xmlBody(String value) {
    value.replace("&", "&amp;");
    value.replace("<", "&lt;");
    value.replace(">", "&gt;");
    return String("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
                  "<ussd-data><language>en</language><ussd-string>") +
           value + "</ussd-string></ussd-data>";
}

String header(const char *sip, const char *name) {
    char value[384];
    return ImsSipClient::extractHeaderValue(sip, name, value, sizeof(value)) ? String(value) : String();
}

String makeBranch() {
    return String("z9hG4bK") + String(esp_random(), HEX);
}
}

const char *UssdSession::state() const {
    switch (_phase) {
        case Phase::Invite: return "starting";
        case Phase::Active: return "waiting";
        case Phase::Prompt: return "prompt";
        case Phase::Done: return "done";
        case Phase::Failed: return "error";
        default: return "idle";
    }
}

void UssdSession::fail(const String &message) {
    _text = message;
    _phase = Phase::Failed;
}

bool UssdSession::transmit(const char *method, const String &body, const char *contentType,
                           const char *extra, unsigned cseq, const String &branch, Send send) const {
    String request;
    if (!request.reserve(1300)) return false;
    request += String(method) + " " + _target + " SIP/2.0\r\n";
    request += String("Via: SIP/2.0/") + (_useTcp ? "TCP " : "UDP ") + _ip + ":" + String(_port) + ";branch=" + branch;
    if (_verify.isEmpty() && !_useTcp) request += ";rport";
    request += "\r\nMax-Forwards: 70\r\n";
    if (!_route.isEmpty()) request += "Route: " + _route + "\r\n";
    request += "From: " + _from + "\r\nTo: " + _to + "\r\nCall-ID: " + _id + "\r\n";
    request += "CSeq: " + String(cseq) + " " + method + "\r\n";
    if (!_verify.isEmpty()) {
        request += "Require: sec-agree\r\nProxy-Require: sec-agree\r\nSecurity-Verify: " + _verify + "\r\n";
    }
    request += extra;
    if (*contentType) request += String("Content-Type: ") + contentType + "\r\n";
    request += "Content-Length: " + String(body.length()) + "\r\n\r\n" + body;
    return request.length() <= 2048 &&
           send(reinterpret_cast<const uint8_t *>(request.c_str()), request.length());
}

bool UssdSession::start(const String &code, const char *identity, const char *domain, const char *ip,
                        unsigned port, const char *route, const char *verify, Send send, bool useTcp) {
    if (_phase == Phase::Invite || _phase == Phase::Active || _phase == Phase::Prompt) return false;
    if (code.length() < 3 || code.length() > 40 || !code.endsWith("#") ||
        (code[0] != '*' && code[0] != '#') ||
        strspn(code.c_str(), "0123456789*#") != code.length()) {
        fail("Codice USSD non valido.");
        return false;
    }
    String encoded = code;
    encoded.replace("#", "%23");
    _target = "sip:" + encoded + ";phone-context=" + domain + "@" + domain + ";user=dialstring";
    const String publicId = String("sip:") + identity + "@" + domain;
    _from = "<" + publicId + ">;tag=" + String(esp_random(), HEX);
    _to = "<" + _target + ">";
    _ip = ip;
    _port = port;
    _useTcp = useTcp;
    _route = route;
    _verify = verify;
    _id = String("ussd-") + String(esp_random(), HEX) + String(esp_random(), HEX) + "@" + _ip;
    _inviteBranch = makeBranch();
    _cseq = 1;
    _infoCseq = 0;
    const String body = "--ussi\r\nContent-Type: application/sdp\r\n\r\nv=0\r\no=- 1 1 IN IP4 " + _ip +
                        "\r\ns=-\r\nc=IN IP4 " + _ip + "\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n"
                        "--ussi\r\nContent-Type: " + kType + "\r\n\r\n" + xmlBody(code) + "\r\n--ussi--\r\n";
    const String extra = "Contact: <sip:" + String(identity) + "@" + _ip + ":" + String(port) +
                         (_useTcp ? ";transport=tcp" : "") + ">\r\n"
                         "Recv-Info: g.3gpp.ussd\r\n"
                         "Accept: application/sdp, application/vnd.3gpp.ussd+xml\r\n"
                         "Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n"
                         "P-Preferred-Identity: <" + publicId + ">\r\n";
    if (!transmit("INVITE", body, "multipart/mixed;boundary=ussi", extra.c_str(), 1, _inviteBranch, send)) {
        fail("Impossibile inviare la richiesta USSD.");
        return false;
    }
    _text = "";
    _phase = Phase::Invite;
    _deadline = millis() + 35000;
    return true;
}

bool UssdSession::reply(const String &input, Send send) {
    if (_phase != Phase::Prompt || input.isEmpty() || input.length() > 80) return false;
    for (size_t i = 0; i < input.length(); ++i) {
        const unsigned char c = input[i];
        if (c < 0x20 || c == 0x7f) return false;
    }
    const unsigned cseq = ++_cseq;
    if (!transmit("INFO", xmlBody(input), kType,
                  "Info-Package: g.3gpp.ussd\r\nContent-Disposition: Info-Package\r\n",
                  cseq, makeBranch(), send)) return false;
    _infoCseq = cseq;
    _phase = Phase::Active;
    _deadline = millis() + 35000;
    return true;
}

bool UssdSession::readResult(const char *sip) {
    const char *body = strstr(sip, "\r\n\r\n");
    if (!body) return false;
    const char *start = strstr(body + 4, "<ussd-string>");
    const char *end = start ? strstr(start += strlen("<ussd-string>"), "</ussd-string>") : nullptr;
    if (!end) {
        start = strstr(body + 4, "<error-code>");
        end = start ? strstr(start += strlen("<error-code>"), "</error-code>") : nullptr;
        if (end) fail("Errore USSD " + String(start, static_cast<unsigned>(end - start)));
        return false;
    }
    _text = String(start, static_cast<unsigned>(end - start));
    _text.trim();
    _text.replace("&lt;", "<");
    _text.replace("&gt;", ">");
    _text.replace("&quot;", "\"");
    _text.replace("&apos;", "'");
    _text.replace("&amp;", "&");
    return true;
}

bool UssdSession::handle(const char *sip, Send send) {
    if (_id.isEmpty() || header(sip, "Call-ID") != _id) return false;
    if (strncmp(sip, "SIP/2.0 ", 8) == 0) {
        const int status = atoi(sip + 8);
        const String cseq = header(sip, "CSeq");
        if (status < 200) return true;
        if (cseq.endsWith(" INVITE") && cseq.toInt() == 1) {
            _to = header(sip, "To");
            if (status < 300) {
                char uri[192];
                const String contact = header(sip, "Contact");
                if (ImsSipClient::extractSipUri(contact.c_str(), uri, sizeof(uri))) _target = uri;
                const String record = header(sip, "Record-Route");
                if (!record.isEmpty()) {
                    _route = "";
                    int last = record.length();
                    while (last > 0) {
                        const int comma = record.lastIndexOf(',', last - 1);
                        String hop = record.substring(comma + 1, last);
                        hop.trim();
                        if (!_route.isEmpty()) _route += ", ";
                        _route += hop;
                        if (comma < 0) break;
                        last = comma;
                    }
                }
                transmit("ACK", "", "", "", 1, makeBranch(), send);
                if (_phase == Phase::Invite) {
                    _phase = Phase::Active;
                    _deadline = millis() + 35000;
                    readResult(sip);
                } else if (_phase == Phase::Failed && _cseq == 1) {
                    transmit("BYE", "", "", "", ++_cseq, makeBranch(), send);
                }
            } else {
                transmit("ACK", "", "", "", 1, _inviteBranch, send);
                if (_phase == Phase::Invite) {
                    fail(status == 404 ? "USSD via IMS non disponibile (SIP 404)." : "Richiesta USSD rifiutata (SIP " + String(status) + ").");
                }
            }
        } else if (cseq.endsWith(" INFO") && cseq.toInt() == _infoCseq && status >= 300) {
            transmit("BYE", "", "", "", ++_cseq, makeBranch(), send);
            fail("Risposta USSD rifiutata (SIP " + String(status) + ").");
        }
        return true;
    }

    const bool isInfo = strncmp(sip, "INFO ", 5) == 0;
    const bool isBye = strncmp(sip, "BYE ", 4) == 0;
    if (!isInfo && !isBye) return false;
    char response[900];
    const unsigned status = isInfo && header(sip, "Info-Package") != "g.3gpp.ussd" ? 469 : 200;
    const size_t len = ImsSipClient::buildSimpleResponse(sip, status, status == 200 ? "OK" : "Bad Info Package",
                                                        _ip.c_str(), false, nullptr, response, sizeof(response));
    if (len) send(reinterpret_cast<const uint8_t *>(response), len);
    if (status != 200 || (_phase != Phase::Active && _phase != Phase::Prompt)) return true;
    const bool hasResult = readResult(sip);
    if (_phase == Phase::Failed) return true;
    if (isBye) {
        _phase = Phase::Done;
        if (!hasResult && _text.isEmpty()) _text = "Sessione USSD conclusa.";
    } else if (hasResult) {
        _phase = Phase::Prompt;
        _deadline = millis() + 90000;
    }
    return true;
}

void UssdSession::poll(Send send) {
    if (_phase != Phase::Invite && _phase != Phase::Active && _phase != Phase::Prompt) return;
    if (static_cast<int32_t>(millis() - _deadline) < 0) return;
    if (_phase == Phase::Invite) transmit("CANCEL", "", "", "", 1, _inviteBranch, send);
    else transmit("BYE", "", "", "", ++_cseq, makeBranch(), send);
    fail("Tempo scaduto per la sessione USSD.");
}

void UssdSession::disconnected() {
    if (_phase == Phase::Invite || _phase == Phase::Active || _phase == Phase::Prompt) {
        fail("Connessione IMS interrotta.");
    }
    _id = "";
}
