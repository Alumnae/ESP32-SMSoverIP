#include "sms_store.h"

#include <LittleFS.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void SmsStore::sanitizeField(const char *in, char *out, size_t outMax) {
    if (!out || outMax == 0) return;
    out[0] = '\0';
    if (!in) return;
    size_t pos = 0;
    for (size_t i = 0; in[i] != '\0' && pos + 1 < outMax; ++i) {
        char c = in[i];
        if (c == '\t' || c == '\r' || c == '\n') {
            out[pos++] = ' ';
        } else {
            out[pos++] = c;
        }
    }
    out[pos] = '\0';
}

bool SmsStore::begin() {
    _mounted = LittleFS.begin(true); // auto-format on first mount
    if (!_mounted) {
        Serial.println("[SMS-STORE] LittleFS mount failed; using RAM only.");
        return false;
    }
    loadFromFlash();
    Serial.printf("[SMS-STORE] LittleFS ready: %u SMS loaded (nextId=%lu)\n",
                  static_cast<unsigned>(_count), static_cast<unsigned long>(_nextId));
    return true;
}

bool SmsStore::loadFromFlash() {
    _count = 0;
    _nextId = 1;
    if (!LittleFS.exists(kPath)) return true;

    File f = LittleFS.open(kPath, "r");
    if (!f) return false;

    while (f.available() && _count < SMS_STORE_MAX) {
        String line = f.readStringUntil('\n');
        if (line.endsWith("\r")) line.remove(line.length() - 1);
        if (line.length() == 0) continue;

        // The optional last field holds the fingerprint of an incoming delivery.
        int p1 = line.indexOf('\t');
        int p2 = (p1 >= 0) ? line.indexOf('\t', p1 + 1) : -1;
        int p3 = (p2 >= 0) ? line.indexOf('\t', p2 + 1) : -1;
        int p4 = (p3 >= 0) ? line.indexOf('\t', p3 + 1) : -1;
        int p5 = (p4 >= 0) ? line.indexOf('\t', p4 + 1) : -1;
        if (p1 < 0 || p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0) continue;

        SmsRecord &r = _items[_count++];
        r = SmsRecord{};
        r.id = static_cast<uint32_t>(strtoul(line.substring(0, p1).c_str(), nullptr, 10));
        r.outgoing = (line.substring(p1 + 1, p2) == "1");
        r.delivered = (line.substring(p2 + 1, p3) == "1");
        snprintf(r.peer, sizeof(r.peer), "%s", line.substring(p3 + 1, p4).c_str());
        snprintf(r.timestamp, sizeof(r.timestamp), "%s", line.substring(p4 + 1, p5).c_str());
        const int fingerprintSeparator = line.indexOf('\t', p5 + 1);
        const int textEnd = fingerprintSeparator < 0 ? line.length() : fingerprintSeparator;
        snprintf(r.text, sizeof(r.text), "%s", line.substring(p5 + 1, textEnd).c_str());
        if (!r.outgoing && fingerprintSeparator >= 0) {
            const String field = line.substring(fingerprintSeparator + 1);
            if (field.length() == 16 && strspn(field.c_str(), "0123456789abcdefABCDEF") == 16) {
                r.deliveryFingerprint = strtoull(field.c_str(), nullptr, 16);
            }
        }
        if (r.id >= _nextId) _nextId = r.id + 1;
    }

    f.close();
    return true;
}

bool SmsStore::saveToFlash() const {
    if (!_mounted) return false;
    File f = LittleFS.open(kPath, "w");
    if (!f) return false;

    for (size_t i = 0; i < _count; ++i) {
        const SmsRecord &r = _items[i];
        f.printf("%lu\t%d\t%d\t%s\t%s\t%s\t%016llx\n",
                 static_cast<unsigned long>(r.id),
                 r.outgoing ? 1 : 0,
                 r.delivered ? 1 : 0,
                 r.peer,
                 r.timestamp,
                 r.text,
                 static_cast<unsigned long long>(r.deliveryFingerprint));
    }
    f.close();
    return true;
}

uint32_t SmsStore::add(bool outgoing, bool delivered,
                       const char *peer, const char *timestamp, const char *text,
                       uint64_t deliveryFingerprint) {
    if (_count >= SMS_STORE_MAX) {
        for (size_t i = 1; i < SMS_STORE_MAX; ++i) {
            _items[i - 1] = _items[i];
        }
        _count = SMS_STORE_MAX - 1;
    }

    SmsRecord &r = _items[_count++];
    r = SmsRecord{};
    r.id = _nextId++;
    r.outgoing = outgoing;
    r.delivered = delivered;
    r.deliveryFingerprint = outgoing ? 0 : deliveryFingerprint;
    sanitizeField(peer, r.peer, sizeof(r.peer));
    if (timestamp && timestamp[0] != '\0') {
        sanitizeField(timestamp, r.timestamp, sizeof(r.timestamp));
    } else {
        uint32_t s = millis() / 1000UL;
        snprintf(r.timestamp, sizeof(r.timestamp), "%02lu:%02lu:%02lu",
                 static_cast<unsigned long>(s / 3600UL),
                 static_cast<unsigned long>((s % 3600UL) / 60UL),
                 static_cast<unsigned long>(s % 60UL));
    }
    sanitizeField(text, r.text, sizeof(r.text));

    saveToFlash();
    return r.id;
}

bool SmsStore::hasReceived(uint64_t deliveryFingerprint) const {
    if (!deliveryFingerprint) return false;
    for (size_t i = 0; i < _count; ++i) {
        if (_items[i].deliveryFingerprint == deliveryFingerprint) return true;
    }
    return false;
}

bool SmsStore::removeById(uint32_t id) {
    bool found = false;
    size_t w = 0;
    for (size_t i = 0; i < _count; ++i) {
        if (_items[i].id == id) {
            found = true;
            continue;
        }
        if (w != i) _items[w] = _items[i];
        w++;
    }
    if (!found) return false;
    _count = w;
    saveToFlash();
    return true;
}

bool SmsStore::clear() {
    _count = 0;
    if (_mounted && LittleFS.exists(kPath)) {
        LittleFS.remove(kPath);
    }
    return true;
}
