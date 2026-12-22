#include "carrier_profiles.h"

#include <LittleFS.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool CarrierProfileManager::mncMatches(const char *a, const char *b) {
    if (!a || !b) return false;
    if (strcmp(a, b) == 0) return true;
    // Compare numerically so "40" matches "040".
    return atoi(a) == atoi(b);
}

bool CarrierProfileManager::begin() {
    _mounted = LittleFS.begin(true);
    _count = 0;
    if (_mounted && LittleFS.exists(kPath)) {
        load();
    }
    seedDefaultsIfEmpty();
    Serial.printf("[CARRIERS] Loaded %u carrier profiles\n", static_cast<unsigned>(_count));
    return _mounted;
}

void CarrierProfileManager::seedDefaultsIfEmpty() {
    if (_count > 0) return;

    // Sensible editable starter presets (stored on LittleFS; edit anytime via Web UI).
    CarrierProfile p;

    // spusu UK (234-40)
    p = CarrierProfile{};
    strcpy(p.mcc, "234"); strcpy(p.mnc, "40"); strcpy(p.name, "spusu UK");
    strcpy(p.apn, "ims"); p.initPort = 500;
    p.useCertReq = true; p.useEapOnly = true; p.useInitialContact = true; p.pcscfAttrType = 20;
    _items[_count++] = p;

    // spusu IT (222-56)
    p = CarrierProfile{};
    strcpy(p.mcc, "222"); strcpy(p.mnc, "56"); strcpy(p.name, "spusu IT");
    strcpy(p.apn, "ims"); p.initPort = 500;
    p.useCertReq = true; p.useEapOnly = true; p.useInitialContact = true; p.pcscfAttrType = 20;
    _items[_count++] = p;

    // WindTre IT (222-88)
    p = CarrierProfile{};
    strcpy(p.mcc, "222"); strcpy(p.mnc, "88"); strcpy(p.name, "WindTre IT");
    strcpy(p.apn, "ims"); p.initPort = 500;
    p.useCertReq = true; p.useEapOnly = true; p.useInitialContact = true; p.pcscfAttrType = 20;
    _items[_count++] = p;

    // Three UK (234-20)
    p = CarrierProfile{};
    strcpy(p.mcc, "234"); strcpy(p.mnc, "20"); strcpy(p.name, "Three UK");
    strcpy(p.apn, "ims"); p.initPort = 500;
    p.useCertReq = true; p.useEapOnly = true; p.useInitialContact = true; p.pcscfAttrType = 20;
    _items[_count++] = p;

    // T-Mobile US (310-260)
    p = CarrierProfile{};
    strcpy(p.mcc, "310"); strcpy(p.mnc, "260"); strcpy(p.name, "T-Mobile US");
    strcpy(p.apn, "ims"); p.initPort = 500;
    p.useCertReq = true; p.useEapOnly = true; p.useInitialContact = true; p.pcscfAttrType = 20;
    _items[_count++] = p;

    // Telus CA (302-220)
    p = CarrierProfile{};
    strcpy(p.mcc, "302"); strcpy(p.mnc, "220"); strcpy(p.name, "Telus CA");
    strcpy(p.apn, "ims"); p.initPort = 500;
    p.useCertReq = true; p.useEapOnly = true; p.useInitialContact = true; p.pcscfAttrType = 20;
    _items[_count++] = p;

    save();
}

bool CarrierProfileManager::load() {
    File f = LittleFS.open(kPath, "r");
    if (!f) return false;
    _count = 0;

    while (f.available() && _count < CARRIER_PROFILES_MAX) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() == 0) continue;

        String parts[12];
        int n = 0;
        int start = 0;
        while (n < 12) {
            int tab = line.indexOf('\t', start);
            if (tab < 0) {
                parts[n++] = line.substring(start);
                break;
            }
            parts[n++] = line.substring(start, tab);
            start = tab + 1;
        }
        if (n < 11) continue;

        CarrierProfile &p = _items[_count++];
        p = CarrierProfile{};
        snprintf(p.mcc, sizeof(p.mcc), "%s", parts[0].c_str());
        snprintf(p.mnc, sizeof(p.mnc), "%s", parts[1].c_str());
        snprintf(p.name, sizeof(p.name), "%s", parts[2].c_str());
        snprintf(p.epdgFqdn, sizeof(p.epdgFqdn), "%s", parts[3].c_str());
        snprintf(p.imsDomain, sizeof(p.imsDomain), "%s", parts[4].c_str());
        snprintf(p.apn, sizeof(p.apn), "%s", parts[5].length() ? parts[5].c_str() : "ims");
        p.initPort = (parts[6].toInt() == 4500) ? 4500 : 500;
        p.useCertReq = (parts[7] == "1");
        p.useEapOnly = (parts[8] == "1");
        p.useInitialContact = (parts[9] == "1");
        p.pcscfAttrType = (parts[10].toInt() == 16384) ? 16384 : 20;
        if (n >= 12) {
            snprintf(p.pcscfOverride, sizeof(p.pcscfOverride), "%s", parts[11].c_str());
        }
    }
    f.close();
    return true;
}

bool CarrierProfileManager::save() const {
    if (!_mounted) return false;
    File f = LittleFS.open(kPath, "w");
    if (!f) return false;
    for (size_t i = 0; i < _count; ++i) {
        const CarrierProfile &p = _items[i];
        f.printf("%s\t%s\t%s\t%s\t%s\t%s\t%u\t%d\t%d\t%d\t%u\t%s\n",
                 p.mcc, p.mnc, p.name, p.epdgFqdn, p.imsDomain, p.apn,
                 p.initPort, p.useCertReq ? 1 : 0, p.useEapOnly ? 1 : 0,
                 p.useInitialContact ? 1 : 0, p.pcscfAttrType, p.pcscfOverride);
    }
    f.close();
    return true;
}

CarrierProfile CarrierProfileManager::resolve(const char *mcc, const char *mnc) const {
    for (size_t i = 0; i < _count; ++i) {
        if (strcmp(_items[i].mcc, mcc) == 0 && mncMatches(_items[i].mnc, mnc)) {
            return _items[i];
        }
    }
    // Generic 3GPP TS 23.003 fallback for any carrier.
    CarrierProfile def;
    if (mcc) snprintf(def.mcc, sizeof(def.mcc), "%s", mcc);
    if (mnc) snprintf(def.mnc, sizeof(def.mnc), "%s", mnc);
    snprintf(def.name, sizeof(def.name), "Generic %s-%s", def.mcc, def.mnc);
    return def;
}

bool CarrierProfileManager::upsert(const CarrierProfile &p) {
    if (p.mcc[0] == '\0' || p.mnc[0] == '\0') return false;
    for (size_t i = 0; i < _count; ++i) {
        if (strcmp(_items[i].mcc, p.mcc) == 0 && mncMatches(_items[i].mnc, p.mnc)) {
            _items[i] = p;
            return save();
        }
    }
    if (_count >= CARRIER_PROFILES_MAX) return false;
    _items[_count++] = p;
    return save();
}

bool CarrierProfileManager::remove(const char *mcc, const char *mnc) {
    size_t w = 0;
    bool found = false;
    for (size_t i = 0; i < _count; ++i) {
        if (strcmp(_items[i].mcc, mcc) == 0 && mncMatches(_items[i].mnc, mnc)) {
            found = true;
            continue;
        }
        if (w != i) _items[w] = _items[i];
        w++;
    }
    if (!found) return false;
    _count = w;
    return save();
}
