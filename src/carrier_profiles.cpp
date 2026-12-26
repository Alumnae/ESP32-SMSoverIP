#include "carrier_profiles.h"

#include <LittleFS.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct KnownPlmn { const char *mcc; const char *mnc; const char *name; };

void applyVoxiSmsDefaults(CarrierProfile &profile) {
    if (strcmp(profile.mcc, "234") != 0 ||
        (strcmp(profile.mnc, "15") != 0 && strcmp(profile.mnc, "015") != 0)) return;
    snprintf(profile.smscOverride, sizeof(profile.smscOverride), "+447785016005");
    snprintf(profile.smsTargetUri, sizeof(profile.smsTargetUri), "tel:+447785016005");
}

// Broad identification catalog assembled from the repository's carrier reference
// data and common home PLMNs. These entries use the generic 3GPP defaults until
// an operator-specific override is saved on the device.
constexpr KnownPlmn kKnownPlmns[] = {
    {"234", "10", "O2 UK"}, {"234", "15", "Vodafone UK"}, {"234", "20", "Three UK"},
    {"234", "30", "EE UK"}, {"234", "40", "spusu UK"},
    {"222", "01", "TIM Italy"}, {"222", "10", "Vodafone Italy"}, {"222", "50", "Iliad Italy"},
    {"222", "56", "spusu Italy"}, {"222", "88", "WindTre Italy"},
    {"208", "01", "Orange France"}, {"208", "10", "SFR France"}, {"208", "15", "Free France"},
    {"208", "20", "Bouygues France"},
    {"214", "01", "Vodafone Spain"}, {"214", "03", "Orange Spain"},
    {"214", "04", "Yoigo Spain"}, {"214", "07", "Movistar Spain"},
    {"262", "01", "Telekom Germany"}, {"262", "02", "Vodafone Germany"},
    {"262", "03", "O2 Germany"}, {"262", "23", "1&1 Germany"},
    {"204", "04", "Vodafone Netherlands"}, {"204", "08", "KPN Netherlands"},
    {"204", "16", "Odido Netherlands"},
    {"232", "01", "A1 Austria"}, {"232", "03", "Magenta Austria"}, {"232", "05", "Drei Austria"},
    {"228", "01", "Swisscom"}, {"228", "02", "Sunrise Switzerland"}, {"228", "03", "Salt Switzerland"},
    {"240", "01", "Telia Sweden"}, {"240", "07", "Tele2 Sweden"},
    {"242", "01", "Telenor Norway"}, {"242", "02", "Telia Norway"},
    {"244", "05", "Elisa Finland"}, {"244", "91", "DNA Finland"},
    {"238", "01", "TDC Denmark"}, {"238", "20", "Telia Denmark"},
    {"260", "01", "Plus Poland"}, {"260", "02", "T-Mobile Poland"},
    {"260", "03", "Orange Poland"}, {"260", "06", "Play Poland"},
    {"268", "01", "Vodafone Portugal"}, {"268", "03", "NOS Portugal"}, {"268", "06", "MEO Portugal"},
    {"272", "01", "Vodafone Ireland"}, {"272", "02", "Three Ireland"}, {"272", "03", "eir Ireland"},
    {"230", "01", "T-Mobile Czechia"}, {"230", "02", "O2 Czechia"}, {"230", "03", "Vodafone Czechia"},
    {"226", "01", "Vodafone Romania"}, {"226", "03", "Orange Romania"}, {"226", "05", "Digi Romania"},
    {"202", "01", "Cosmote Greece"}, {"202", "05", "Vodafone Greece"},
    {"310", "260", "T-Mobile US"}, {"310", "410", "AT&T US"}, {"311", "480", "Verizon US"},
    {"302", "220", "TELUS Canada"}, {"302", "610", "Bell Canada"}, {"302", "720", "Rogers Canada"},
    {"505", "01", "Telstra Australia"}, {"505", "02", "Optus Australia"}, {"505", "03", "Vodafone Australia"},
    {"530", "01", "One NZ"}, {"530", "05", "Spark NZ"},
    {"440", "10", "NTT docomo Japan"}, {"440", "11", "Rakuten Mobile Japan"},
    {"440", "20", "SoftBank Japan"}, {"440", "50", "KDDI Japan"},
    {"450", "05", "SK Telecom Korea"}, {"450", "06", "LG U+ Korea"}, {"450", "08", "KT Korea"},
    {"460", "00", "China Mobile"}, {"460", "01", "China Unicom"}, {"460", "03", "China Telecom"},
    {"460", "02", "China Mobile"}, {"460", "06", "China Unicom"}, {"460", "05", "China Telecom"},
    {"404", "45", "Airtel India"}, {"405", "840", "Jio India"}, {"404", "86", "Vi India"},
    {"724", "05", "Claro Brazil"}, {"724", "06", "Vivo Brazil"}, {"724", "02", "TIM Brazil"},
    {"454", "00", "csl Hong Kong"}, {"454", "04", "Hutchison Hong Kong"},
    {"454", "12", "CMHK Hong Kong"}, {"455", "00", "SmarTone Hong Kong"},
    {"525", "01", "Singtel Singapore"}, {"525", "03", "M1 Singapore"}, {"525", "05", "StarHub Singapore"},
    {"655", "01", "Vodacom South Africa"}, {"655", "02", "Telkom South Africa"}, {"655", "10", "MTN South Africa"},
    {"424", "02", "e& UAE"}, {"424", "03", "du UAE"},
    {"286", "01", "Turkcell Türkiye"}, {"286", "02", "Vodafone Türkiye"}, {"286", "03", "Türk Telekom Türkiye"},
    {"222", "99", "WindTre Italy"}, {"234", "33", "EE UK"}, {"310", "150", "Cricket Wireless"},
    {"255", "06", "lifecell UA"},
};

} // namespace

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
    seedKnownCatalog();
    Serial.printf("[CARRIERS] Loaded %u carrier profiles\n", static_cast<unsigned>(_count));
    return _mounted;
}

void CarrierProfileManager::seedKnownCatalog() {
    bool changed = false;
    for (const KnownPlmn &known : kKnownPlmns) {
        bool found = false;
        for (size_t i = 0; i < _count; ++i) {
            if (strcmp(_items[i].mcc, known.mcc) == 0 && mncMatches(_items[i].mnc, known.mnc)) {
                found = true;
                break;
            }
        }
        if (found || _count >= CARRIER_PROFILES_MAX) continue;
        CarrierProfile p;
        snprintf(p.mcc, sizeof(p.mcc), "%s", known.mcc);
        snprintf(p.mnc, sizeof(p.mnc), "%s", known.mnc);
        snprintf(p.name, sizeof(p.name), "%s", known.name);
        applyVoxiSmsDefaults(p);
        if (strcmp(p.mcc, "255") == 0 && strcmp(p.mnc, "06") == 0) {
            p.useCertReq = false; // lifecell ePDG rejects CERTREQ with NOTIFY=7 (INVALID_SYNTAX)
        }
        _items[_count++] = p;
        changed = true;
    }
    if (changed) save();
}

bool CarrierProfileManager::load() {
    File f = LittleFS.open(kPath, "r");
    if (!f) return false;
    _count = 0;
    bool migrated = false;

    while (f.available() && _count < CARRIER_PROFILES_MAX) {
        String line = f.readStringUntil('\n');
        if (line.endsWith("\r")) line.remove(line.length() - 1);
        if (line.length() == 0) continue;

        String parts[18];
        int n = 0;
        int start = 0;
        while (n < 18) {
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
        if (n >= 13 && parts[12].length()) snprintf(p.paniNodeId, sizeof(p.paniNodeId), "%s", parts[12].c_str());
        if (n >= 14 && parts[13].length()) snprintf(p.securityClientAlg, sizeof(p.securityClientAlg), "%s", parts[13].c_str());
        if (n >= 15 && parts[14].length()) snprintf(p.securityClientEalg, sizeof(p.securityClientEalg), "%s", parts[14].c_str());
        if (n >= 16) p.secAgreeOnInitialRegister = (parts[15] == "1");
        if (n >= 17) snprintf(p.smsTargetUri, sizeof(p.smsTargetUri), "%s", parts[16].c_str());
        if (n >= 18) {
            snprintf(p.smscOverride, sizeof(p.smscOverride), "%s", parts[17].c_str());
        } else {
            applyVoxiSmsDefaults(p);
            if (p.smscOverride[0]) migrated = true;
        }
    }
    f.close();
    if (migrated && !save()) Serial.println("[CARRIERS] Could not persist VOXI SMS defaults");
    return true;
}

bool CarrierProfileManager::save() const {
    if (!_mounted) return false;
    File f = LittleFS.open(kPath, "w");
    if (!f) return false;
    for (size_t i = 0; i < _count; ++i) {
        const CarrierProfile &p = _items[i];
        f.printf("%s\t%s\t%s\t%s\t%s\t%s\t%u\t%d\t%d\t%d\t%u\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
                 p.mcc, p.mnc, p.name, p.epdgFqdn, p.imsDomain, p.apn,
                 p.initPort, p.useCertReq ? 1 : 0, p.useEapOnly ? 1 : 0,
                 p.useInitialContact ? 1 : 0, p.pcscfAttrType, p.pcscfOverride,
                 p.paniNodeId, p.securityClientAlg, p.securityClientEalg,
                 p.secAgreeOnInitialRegister ? 1 : 0, p.smsTargetUri, p.smscOverride);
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

CarrierProfile CarrierProfileManager::resolveOrCreate(const char *mcc, const char *mnc) {
    CarrierProfile profile = resolve(mcc, mnc);
    if (strncmp(profile.name, "Generic ", 8) == 0) {
        snprintf(profile.name, sizeof(profile.name), "Auto %s-%s", profile.mcc, profile.mnc);
        upsert(profile);
    }
    return profile;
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
