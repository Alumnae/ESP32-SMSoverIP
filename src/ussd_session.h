#pragma once

#include <Arduino.h>

class UssdSession {
public:
    using Send = bool (*)(const uint8_t *, size_t);

    bool start(const String &code, const char *identity, const char *domain, const char *ip,
               unsigned port, const char *route, const char *verify, Send send, bool useTcp = false);
    bool reply(const String &input, Send send);
    bool handle(const char *sip, Send send);
    void poll(Send send);
    void disconnected();
    const char *state() const;
    const String &text() const { return _text; }

private:
    enum class Phase { Idle, Invite, Active, Prompt, Done, Failed };
    Phase _phase = Phase::Idle;
    uint32_t _deadline = 0;
    unsigned _cseq = 1;
    unsigned _infoCseq = 0;
    unsigned _port = 5060;
    bool _useTcp = false;
    String _id, _from, _to, _target, _route, _ip, _verify, _inviteBranch, _text;

    bool transmit(const char *method, const String &body, const char *contentType,
                  const char *extra, unsigned cseq, const String &branch, Send send) const;
    bool readResult(const char *sip);
    void fail(const String &message);
};
