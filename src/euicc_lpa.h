#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

#include "sim_iso7816.h"

static constexpr size_t EUICC_MAX_PROFILES = 16;

struct EuiccProfile {
    char iccid[24] = {0};
    char isdpAid[36] = {0};
    bool enabled = false;
    uint8_t profileClass = 2; // 0=test, 1=provisioning, 2=operational
    char nickname[65] = {0};
    char provider[65] = {0};
    char name[65] = {0};
};

struct EuiccInfo {
    bool isdROk = false;
    char eid[36] = {0};
    char specVersion[16] = {0};
    size_t profileCount = 0;
    EuiccProfile profiles[EUICC_MAX_PROFILES];
    char lastError[96] = {0};
};

class EuiccLpa {
public:
    EuiccLpa(SimIso7816 &sim);

    bool selectIsdR(uint16_t &sw);
    void closeIsdR();
    bool refresh(EuiccInfo &info);

    bool getEid(char *out, size_t outMax);
    bool getProfilesInfo(EuiccInfo &info);

    bool enableProfile(const char *iccid, uint8_t &resultCode, char *errOut, size_t errMax);
    bool disableProfile(const char *iccid, uint8_t &resultCode, char *errOut, size_t errMax);
    bool deleteProfile(const char *iccid, uint8_t &resultCode, char *errOut, size_t errMax);
    bool setNickname(const char *iccid, const char *nickname, uint8_t &resultCode, char *errOut, size_t errMax);

    // Low-level ES10x STORE DATA command (supports extended response via 0x61).
    bool es10StoreData(const uint8_t *cmd, size_t cmdLen,
                       uint8_t *resp, size_t respMax, size_t &respLen,
                       uint16_t &sw);

    static bool encodeIccidBcd(const char *iccid, uint8_t out[10]);
    static void decodeIccidBcd(const uint8_t *in, size_t len, char *out, size_t outMax);

private:
    SimIso7816 &_sim;
    uint8_t _channel = 0;

    bool parseBerTlv(const uint8_t *buf, size_t len, size_t &pos,
                     uint32_t &tag, const uint8_t *&val, size_t &valLen);
    void parseProfileEntry(const uint8_t *data, size_t len, EuiccProfile &p);
    bool parseResultCode(const uint8_t *resp, size_t respLen, uint32_t outerTag, uint8_t &resultCode);
};
