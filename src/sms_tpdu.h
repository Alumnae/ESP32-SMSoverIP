#pragma once

#include <stddef.h>
#include <stdint.h>

struct DecodedSms {
    bool valid = false;
    uint8_t rpMsgRef = 0;
    uint8_t tpduRef = 0;
    uint8_t dcs = 0;
    bool hasUdh = false;
    uint64_t deliveryFingerprint = 0;
    char smsc[24] = {0};
    char sender[24] = {0};
    char timestamp[24] = {0}; // YYYY-MM-DD HH:MM:SS
    char text[512] = {0};     // UTF-8
};

namespace SmsTpdu {

// Decode incoming RP-DATA (MTI = 0x01 network->MS) containing SMS-DELIVER TPDU.
bool decodeRpDataMt(const uint8_t *rpdu, size_t rpduLen, DecodedSms &out);

// Decode raw SMS-DELIVER TPDU (without RP-DATA wrapper).
bool decodeSmsDeliver(const uint8_t *tpdu, size_t tpduLen, DecodedSms &out);

// Encode outgoing RP-DATA (MTI = 0x00 MS->network) containing SMS-SUBMIT TPDU.
// Automatically chooses GSM-7 when possible, otherwise UCS-2 (UTF-16BE).
bool encodeRpDataMo(uint8_t rpMsgRef, uint8_t tpMsgRef,
                    const char *smsc, const char *destNumber, const char *utf8Text,
                    uint8_t *outRpdu, size_t outMax, size_t &outLen);

// Build RP-ACK (MS->network, MTI = 0x02) for an accepted MT RP-DATA.
size_t buildRpAckMo(uint8_t rpMsgRef, uint8_t out[2]);

// Decode GSM-7 packed septets into UTF-8.
bool decodeGsm7(const uint8_t *data, size_t byteLen, size_t septetCount, size_t skipSeptets,
                char *outUtf8, size_t outMax);

// Encode ASCII/basic UTF-8 into GSM-7 packed septets. Returns false if non-GSM-7 char present.
bool encodeGsm7(const char *utf8, uint8_t *outBytes, size_t outMax,
                size_t &outByteLen, size_t &outSeptetCount);

// Decode UCS-2 (UTF-16BE) into UTF-8.
bool decodeUcs2Be(const uint8_t *data, size_t byteLen, char *outUtf8, size_t outMax);

// Encode UTF-8 into UCS-2 (UTF-16BE, BMP code points).
bool encodeUcs2Be(const char *utf8, uint8_t *outBytes, size_t outMax, size_t &outByteLen);

} // namespace SmsTpdu
