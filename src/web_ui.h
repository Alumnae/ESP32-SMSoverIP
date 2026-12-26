#pragma once

#include <Arduino.h>
#include <WebServer.h>

#include "carrier_profiles.h"
#include "euicc_lpa.h"
#include "ims_sip.h"
#include "sim_iso7816.h"
#include "sms_store.h"
#include "sms_tpdu.h"
#include "swu_ike.h"

class WebUiServer {
public:
    WebUiServer(SimIso7816 &sim, EuiccLpa &lpa, SimIdentity &id, EuiccInfo &euicc,
                SwuIkeClient &swu, ImsSipClient &ims, SmsStore &smsStore,
                CarrierProfileManager &carriers);

    void begin(uint16_t port = 80);
    void handleClient();

private:
    SimIso7816 &_sim;
    EuiccLpa &_lpa;
    SimIdentity &_id;
    EuiccInfo &_euicc;
    SwuIkeClient &_swu;
    ImsSipClient &_ims;
    SmsStore &_smsStore;
    CarrierProfileManager &_carriers;
    uint8_t _rpMsgRef = 1;
    uint8_t _tpMsgRef = 1;
    bool _caUploadOk = false;
    WebServer _server{80};

    void handleRoot();
    void handleApiStatus();
    void handleApiProfiles();
    void handleApiEnable();
    void handleApiDisable();
    void handleApiNickname();
    void handleApiDelete();
    void handleApiReset();
    void handleApiApdu();

    void handleApiSms(bool statusOnly = false);
    void handleApiVowifiStart();
    void handleApiVowifiStop();
    void handleApiSmsSend();
    void handleApiSmsDelete();
    void handleApiSmsClear();

    void handleApiCarriers();
    void handleApiCarriersSave();
    void handleApiCarriersDelete();

    static String jsonEscape(const char *s);
    static size_t parseHex(const String &s, uint8_t *out, size_t maxLen);
};
