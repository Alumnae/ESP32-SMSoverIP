#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

static constexpr size_t CARRIER_PROFILES_MAX = 128;

struct CarrierProfile {
    char mcc[4] = {0};
    char mnc[4] = {0};
    char name[32] = {0};
    char epdgFqdn[80] = {0};    // empty = 3GPP TS 23.003 default
    char imsDomain[64] = {0};   // empty = 3GPP TS 23.003 default
    char apn[32] = "ims";
    uint16_t initPort = 500;    // 500 or 4500
    bool useCertReq = true;
    bool useEapOnly = true;
    bool useInitialContact = true;
    uint16_t pcscfAttrType = 20; // 20 (RFC 8598) or 16384 (legacy 3GPP)
    char pcscfOverride[32] = {0};
    // IMS/SIP operator-specific settings; stored in /carriers.tsv after legacy columns.
    char paniNodeId[13] = "001122334455";
    char securityClientAlg[24] = "hmac-sha-1-96";
    char securityClientEalg[24] = "aes-cbc";
    bool secAgreeOnInitialRegister = false; // false = auto-negotiate if challenged with 421
    char smsTargetUri[96] = {0}; // Empty derives the SIP SMSC URI from the SIM SMSC number.
    char smscOverride[24] = {0}; // Empty uses the SMSC read from the SIM.
};

class CarrierProfileManager {
public:
    bool begin();

    // Find profile by MCC/MNC; returns default 3GPP profile if none stored.
    CarrierProfile resolve(const char *mcc, const char *mnc) const;
    // Return the existing/bundled profile, or save a generic profile for a new SIM PLMN.
    CarrierProfile resolveOrCreate(const char *mcc, const char *mnc);

    bool upsert(const CarrierProfile &p);
    bool remove(const char *mcc, const char *mnc);

    size_t count() const { return _count; }
    const CarrierProfile &at(size_t idx) const { return _items[idx]; }

private:
    bool _mounted = false;
    size_t _count = 0;
    CarrierProfile _items[CARRIER_PROFILES_MAX];
    static constexpr const char *kPath = "/carriers.tsv";

    void seedKnownCatalog();
    bool load();
    bool save() const;
    static bool mncMatches(const char *a, const char *b);
};
