#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

static constexpr size_t SMS_STORE_MAX = 64;

struct SmsRecord {
    uint32_t id = 0;
    bool outgoing = false;  // false=RX, true=TX
    bool delivered = false; // true=RX received or TX sent over IMS; false=TX encoded/queued
    uint64_t deliveryFingerprint = 0;
    char peer[24] = {0};
    char timestamp[24] = {0};
    char text[384] = {0};
};

class SmsStore {
public:
    bool begin();

    uint32_t add(bool outgoing, bool delivered,
                 const char *peer, const char *timestamp, const char *text,
                 uint64_t deliveryFingerprint = 0);
    bool hasReceived(uint64_t deliveryFingerprint) const;
    bool removeById(uint32_t id);
    bool clear();

    size_t count() const { return _count; }
    const SmsRecord &at(size_t idx) const { return _items[idx]; }
    bool isMounted() const { return _mounted; }

private:
    bool _mounted = false;
    uint32_t _nextId = 1;
    size_t _count = 0;
    SmsRecord _items[SMS_STORE_MAX];

    static constexpr const char *kPath = "/sms.tsv";

    bool loadFromFlash();
    bool saveToFlash() const;
    static void sanitizeField(const char *in, char *out, size_t outMax);
};
