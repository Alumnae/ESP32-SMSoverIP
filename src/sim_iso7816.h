#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

struct SimIdentity {
    bool atrValid = false;
    uint8_t atr[33] = {0};
    size_t atrLen = 0;
    bool inverseConvention = false;

    char iccid[24] = {0};
    char imsi[20] = {0};
    char mcc[4] = {0};
    char mnc[4] = {0};
    uint8_t mncDigits = 2;

    char smsc[24] = {0};
    char epdgFqdn[80] = {0};
    char imsDomain[64] = {0};
    char nai[96] = {0};

    uint8_t usimAid[16] = {0};
    size_t usimAidLen = 0;
};

struct SimAuthResult {
    bool ok = false;
    bool syncFailure = false; // 0xDC -> AUTS present
    uint8_t res[16] = {0};
    size_t resLen = 0;
    uint8_t ck[16] = {0};
    uint8_t ik[16] = {0};
    uint8_t auts[16] = {0};
    size_t autsLen = 0;
    uint16_t sw = 0;
};

class SimIso7816 {
public:
    SimIso7816(int ioPin, int clkPin, int rstPin, int vccEnPin = -1, bool vccActiveHigh = true);

    bool begin(uint32_t clkHz = 3571200UL);
    void powerOff();

    // Cold reset and ATR read (ISO 7816-3 T=0).
    bool resetAndReadAtr(SimIdentity &id);
    const char *lastDiag() const { return _lastDiag; }
    uint32_t clkHz() const { return _clkHz; }
    uint32_t baudRate() const { return _baud; }

    // Raw APDU exchange with T=0 procedure byte handling (0x60/0x61/0x6C/ACK).
    // If outData is nullptr or outMax is too small, returns false.
    bool transceiveApdu(const uint8_t *cmd, size_t cmdLen,
                        uint8_t *outData, size_t outMax, size_t &outLen,
                        uint16_t &sw);

    // High-level USIM helpers.
    bool loadIdentity(SimIdentity &id);
    bool selectFile(uint16_t fid, uint16_t &sw);
    bool selectUsimAid(SimIdentity &id);
    bool readIccid(SimIdentity &id);
    bool readImsi(SimIdentity &id);
    bool readSmsp(SimIdentity &id);
    bool verifyPin(const char *pin, uint16_t &sw);

    // 3G/UMTS Security Context AUTHENTICATE (INS 0x88, P1=0x00, P2=0x81).
    bool authenticate3g(const uint8_t rand[16], const uint8_t autn[16], SimAuthResult &out);

    static void deriveCarrierHosts(SimIdentity &id);

private:
    int _ioPin;
    int _clkPin;
    int _rstPin;
    int _vccEnPin;
    bool _vccActiveHigh;
    uint32_t _clkHz = 3571200UL;
    uint32_t _baud = 9600UL;
    uint32_t _etuUs = 104;
    bool _inverse = false;
    bool _powered = false;
    char _lastDiag[160] = {0};

    static constexpr int kLedcChannel = 0;

    void setVcc(bool on);
    void startClock();
    void stopClock();
    void setIoInput();
    void setIoOutputLow();
    int readIo() const;

    bool txByte(uint8_t b);
    bool rxByte(uint8_t &b, uint32_t timeoutMs);
    static uint8_t decodeByte(uint8_t raw, bool inverse);
    static uint8_t encodeByte(uint8_t b, bool inverse);
    static uint8_t evenParity(uint8_t v);
    static void decodeBcdDigits(const uint8_t *in, size_t len, bool skipFirstNibble, char *out, size_t outMax);
};
