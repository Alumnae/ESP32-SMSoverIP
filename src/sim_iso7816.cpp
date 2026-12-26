#include "sim_iso7816.h"

#include <stdio.h>
#include <string.h>

#include "config.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp32-hal-uart.h"
#include "esp_timer.h"

namespace {

constexpr uart_port_t kSimUart = UART_NUM_1;
static uart_t *g_simUart = nullptr;

inline uint64_t nowUs() {
    return static_cast<uint64_t>(esp_timer_get_time());
}

inline void waitUntilUs(uint64_t targetUs) {
    while (nowUs() < targetUs) {
        // Busy-wait for accurate ISO 7816-3 ETU timing.
    }
}

uint8_t reverseBits8(uint8_t b) {
    b = static_cast<uint8_t>(((b & 0xF0) >> 4) | ((b & 0x0F) << 4));
    b = static_cast<uint8_t>(((b & 0xCC) >> 2) | ((b & 0x33) << 2));
    b = static_cast<uint8_t>(((b & 0xAA) >> 1) | ((b & 0x55) << 1));
    return b;
}

} // namespace

SimIso7816::SimIso7816(int ioPin, int clkPin, int rstPin, int vccEnPin, bool vccActiveHigh)
    : _ioPin(ioPin),
      _clkPin(clkPin),
      _rstPin(rstPin),
      _vccEnPin(vccEnPin),
      _vccActiveHigh(vccActiveHigh) {}

bool SimIso7816::begin(uint32_t clkHz) {
    _clkHz = clkHz;
    // Default ISO 7816-3 Fi=372, Di=1 -> ETU = 372 / f_clk
    _etuUs = static_cast<uint32_t>((372ULL * 1000000ULL + (_clkHz / 2)) / _clkHz);

    if (_vccEnPin >= 0) {
        pinMode(_vccEnPin, OUTPUT);
        setVcc(false);
    }

    pinMode(_rstPin, OUTPUT);
    digitalWrite(_rstPin, LOW);

    // Configure LEDC timer/channel for CLK output (50% duty).
    // Use 1-bit resolution (duty=1) for finer integer clock division on ESP32-S3 80 MHz APB,
    // and derive the UART baud rate from the ACTUAL achieved LEDC frequency so baud error < 0.1%.
    double actualClk = ledcSetup(kLedcChannel, _clkHz, 1);
    if (actualClk > 100000.0) {
        _clkHz = static_cast<uint32_t>(actualClk + 0.5);
        _etuUs = static_cast<uint32_t>((372ULL * 1000000ULL + (_clkHz / 2)) / _clkHz);
    }
    ledcAttachPin(_clkPin, kLedcChannel);
    stopClock();

    // Configure hardware UART1 for ISO 7816-3 (8E2, Fi=372 Di=1 -> baud = actual_f_clk / 372).
    if (SIM_IO_TX_GPIO >= 0) {
        _baud = (_clkHz + 186UL) / 372UL;
        if (g_simUart) {
            uartEnd(kSimUart);
            g_simUart = nullptr;
        }
        g_simUart = uartBegin(kSimUart, _baud, SERIAL_8E2, _ioPin, SIM_IO_TX_GPIO, 256, 256, 0, 122);
        if (g_simUart) {
            uartSetMode(g_simUart, UART_MODE_RS485_HALF_DUPLEX);
            uartSetRxTimeout(g_simUart, 3);
            uartFlush(g_simUart);
            gpio_pullup_en(static_cast<gpio_num_t>(_ioPin));
            // Default to RX mode (disconnect TX from SIM IO path).
            uartSetPins(kSimUart, _ioPin, SIM_IO_TX_GPIO, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
            snprintf(_lastDiag, sizeof(_lastDiag), "SIM UART clk=%luHz baud=%lu",
                     static_cast<unsigned long>(_clkHz), static_cast<unsigned long>(_baud));
            Serial.printf("[SIM] UART1 half-duplex ready: clk=%luHz baud=%lu RX=%d TX=%d\n",
                          static_cast<unsigned long>(_clkHz),
                          static_cast<unsigned long>(_baud), _ioPin, SIM_IO_TX_GPIO);
        }
    }

    return true;
}

void SimIso7816::setVcc(bool on) {
    if (_vccEnPin < 0) return;
    digitalWrite(_vccEnPin, (on == _vccActiveHigh) ? HIGH : LOW);
}

void SimIso7816::startClock() {
    ledcWrite(kLedcChannel, 1); // 50% duty cycle with 1-bit resolution
}

void SimIso7816::stopClock() {
    ledcWrite(kLedcChannel, 0);
}

void SimIso7816::setIoInput() {
    pinMode(_ioPin, INPUT_PULLUP);
}

void SimIso7816::setIoOutputLow() {
    pinMode(_ioPin, OUTPUT_OPEN_DRAIN);
    gpio_pullup_en(static_cast<gpio_num_t>(_ioPin));
    digitalWrite(_ioPin, LOW);
}

int SimIso7816::readIo() const {
    return digitalRead(_ioPin);
}

uint8_t SimIso7816::evenParity(uint8_t v) {
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return v & 1;
}

uint8_t SimIso7816::encodeByte(uint8_t b, bool inverse) {
    if (!inverse) return b;
    return static_cast<uint8_t>(~reverseBits8(b));
}

uint8_t SimIso7816::decodeByte(uint8_t raw, bool inverse) {
    if (!inverse) return raw;
    return static_cast<uint8_t>(reverseBits8(static_cast<uint8_t>(~raw)));
}

bool SimIso7816::txByte(uint8_t b) {
    const uint8_t wire = encodeByte(b, _inverse);
    if (g_simUart && SIM_IO_TX_GPIO >= 0) {
        uartSetPins(kSimUart, SIM_IO_TX_GPIO, _ioPin, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
        uart_write_bytes(kSimUart, reinterpret_cast<const char *>(&wire), 1);
        uart_wait_tx_done(kSimUart, pdMS_TO_TICKS(50));
        uart_flush_input(kSimUart);
        uartSetPins(kSimUart, _ioPin, SIM_IO_TX_GPIO, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
        return true;
    }
    const uint8_t parity = _inverse ? (evenParity(wire) ^ 1U) : evenParity(wire);

    noInterrupts();
    pinMode(_ioPin, OUTPUT_OPEN_DRAIN);
    gpio_pullup_en(static_cast<gpio_num_t>(_ioPin));
    uint64_t t = nowUs();

    // Start bit (LOW)
    digitalWrite(_ioPin, LOW);
    t += _etuUs;
    waitUntilUs(t);

    // 8 data bits LSB first
    for (int i = 0; i < 8; ++i) {
        digitalWrite(_ioPin, (wire >> i) & 1U ? HIGH : LOW);
        t += _etuUs;
        waitUntilUs(t);
    }

    // Parity bit
    digitalWrite(_ioPin, parity ? HIGH : LOW);
    t += _etuUs;
    waitUntilUs(t);

    // Guard time: release line HIGH for 2 ETUs (ISO 7816-3 T=0).
    setIoInput();
    t += static_cast<uint64_t>(_etuUs) * 2ULL;
    waitUntilUs(t);
    interrupts();

    return true;
}

bool SimIso7816::rxByte(uint8_t &b, uint32_t timeoutMs) {
    if (g_simUart && SIM_IO_TX_GPIO >= 0) {
        uint8_t raw = 0;
        int n = uart_read_bytes(kSimUart, &raw, 1, pdMS_TO_TICKS(timeoutMs));
        if (n == 1) {
            b = decodeByte(raw, _inverse);
            return true;
        }
        return false;
    }
    setIoInput();
    const uint64_t deadlineUs = nowUs() + static_cast<uint64_t>(timeoutMs) * 1000ULL;

    // Wait for start bit (falling edge -> LOW).
    while (readIo() == HIGH) {
        if (nowUs() >= deadlineUs) {
            return false;
        }
    }

    noInterrupts();
    // Sample in the middle of each bit cell.
    uint64_t t = nowUs() + (_etuUs / 2) + _etuUs;
    uint8_t raw = 0;
    for (int i = 0; i < 8; ++i) {
        waitUntilUs(t);
        if (readIo() == HIGH) {
            raw |= static_cast<uint8_t>(1U << i);
        }
        t += _etuUs;
    }

    // Skip parity bit and wait until stop bit.
    waitUntilUs(t);
    (void)readIo(); // parity check can be added when validating on real PCB
    t += _etuUs;
    waitUntilUs(t);
    interrupts();

    b = decodeByte(raw, _inverse);
    return true;
}

void SimIso7816::powerOff() {
    digitalWrite(_rstPin, LOW);
    delay(2);
    stopClock();
    if (!g_simUart) setIoInput();
    setVcc(false);
    _powered = false;
}

bool SimIso7816::resetAndReadAtr(SimIdentity &id) {
    id = SimIdentity{};
    _inverse = false;

    powerOff();
    delay(25);

    // ISO 7816-3 cold activation sequence: VCC -> IO released -> CLK -> RST HIGH.
    setVcc(true);
    delay(10);
    if (!g_simUart) {
        setIoInput();
    } else {
        gpio_pullup_en(static_cast<gpio_num_t>(_ioPin));
        uartSetPins(kSimUart, _ioPin, SIM_IO_TX_GPIO, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    }
    startClock();
    // Wait at least 40,000 clock cycles (~12 ms at 3.57 MHz) before raising RST.
    delay(15);
    if (g_simUart) {
        uart_flush_input(kSimUart);
    }
    digitalWrite(_rstPin, HIGH);

    // Read raw ATR bytes (capture all bytes for diagnostics).
    uint8_t raw[48] = {0};
    size_t rawLen = 0;
    if (g_simUart && SIM_IO_TX_GPIO >= 0) {
        int n = uart_read_bytes(kSimUart, raw, sizeof(raw), pdMS_TO_TICKS(250));
        if (n > 0) rawLen = static_cast<size_t>(n);
        if (rawLen > 0 && rawLen < sizeof(raw)) {
            int n2 = uart_read_bytes(kSimUart, raw + rawLen, sizeof(raw) - rawLen, pdMS_TO_TICKS(100));
            if (n2 > 0) rawLen += static_cast<size_t>(n2);
        }
    } else {
        uint8_t b = 0;
        while (rawLen < sizeof(raw) && rxByte(b, rawLen == 0 ? 250 : 100)) {
            raw[rawLen++] = b;
        }
    }

    // Format diagnostic snapshot: clk, baud, rawLen, first 16 raw bytes.
    size_t dp = static_cast<size_t>(snprintf(_lastDiag, sizeof(_lastDiag),
                "ATR clk=%lu baud=%lu n=%u:",
                static_cast<unsigned long>(_clkHz), static_cast<unsigned long>(_baud),
                static_cast<unsigned>(rawLen)));
    for (size_t i = 0; i < rawLen && i < 16 && dp + 3 < sizeof(_lastDiag); ++i) {
        dp += static_cast<size_t>(snprintf(_lastDiag + dp, sizeof(_lastDiag) - dp, " %02X", raw[i]));
    }

    // Skip leading 0x00 glitch bytes before TS.
    size_t start = 0;
    while (start < rawLen && raw[start] == 0x00) start++;
    if (start >= rawLen) return false;

    uint8_t ts = raw[start];
    if (ts == 0x03) ts = 0x3F; // Inverse-convention TS seen by direct-order UART
    if (ts != 0x3B && ts != 0x3F) return false;

    _inverse = (ts == 0x3F);
    id.inverseConvention = _inverse;
    id.atr[0] = ts;
    id.atrLen = 1;
    for (size_t i = start + 1; i < rawLen && id.atrLen < sizeof(id.atr); ++i) {
        id.atr[id.atrLen++] = decodeByte(raw[i], _inverse);
    }

    id.atrValid = (id.atrLen >= 2);
    _powered = id.atrValid;
    return id.atrValid;
}

bool SimIso7816::transceiveApdu(const uint8_t *cmd, size_t cmdLen,
                                uint8_t *outData, size_t outMax, size_t &outLen,
                                uint16_t &sw) {
    outLen = 0;
    sw = 0;
    if (!_powered || !cmd || cmdLen < 4) return false;

    const uint8_t originalCla = cmd[0];
    const uint8_t responseCla = originalCla & ((originalCla & 0x40) ? 0x4F : 0x03);
    uint8_t cla = originalCla;
    uint8_t ins = cmd[1];
    uint8_t p1 = cmd[2];
    uint8_t p2 = cmd[3];
    uint8_t p3 = (cmdLen >= 5) ? cmd[4] : 0x00;
    const uint8_t *data = (cmdLen > 5) ? (cmd + 5) : nullptr;
    size_t lc = (cmdLen > 5) ? p3 : 0;
    if (data && (lc == 0 || cmdLen - 5 < lc)) return false;
    size_t receivedTotal = 0;
    bool sendingGetResponse = false;
    const uint64_t exchangeDeadlineUs = nowUs() + 16000000ULL;

    // Retry loop for 0x6C XX (wrong Le) or chained 0x61 XX (GET RESPONSE).
    for (int depth = 0; depth < 64 && nowUs() < exchangeDeadlineUs; ++depth) {
        // Send 5-byte T=0 command header (single UART burst like 9eSIM eLPA).
        uint8_t hdr[5] = {cla, ins, p1, p2, p3};
        if (g_simUart && SIM_IO_TX_GPIO >= 0) {
            uint8_t wireHdr[5];
            for (int i = 0; i < 5; ++i) wireHdr[i] = encodeByte(hdr[i], _inverse);
            uartSetPins(kSimUart, SIM_IO_TX_GPIO, _ioPin, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
            uart_write_bytes(kSimUart, reinterpret_cast<const char *>(wireHdr), 5);
            uart_wait_tx_done(kSimUart, pdMS_TO_TICKS(50));
            uart_flush_input(kSimUart);
            uartSetPins(kSimUart, _ioPin, SIM_IO_TX_GPIO, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
        } else {
            for (int i = 0; i < 5; ++i) txByte(hdr[i]);
        }

        size_t sent = 0;
        const size_t expectedRx = (lc == 0 && cmdLen >= 5) ? (p3 == 0 ? 256 : p3) : 0;
        size_t receivedThisBlock = 0;
        const size_t blockStart = receivedTotal;
        bool done = false;
        // A card can stretch processing with NULL procedure bytes (0x60), but
        // it must not hold the web request forever if it gets stuck.
        const uint64_t procedureDeadlineUs = nowUs() + 10000000ULL;

        while (!done) {
            if (nowUs() >= procedureDeadlineUs || nowUs() >= exchangeDeadlineUs) {
                Serial.printf("[APDU] procedure timeout ins=%02X depth=%d sent=%u\n",
                              ins, depth, static_cast<unsigned>(sent));
                return false;
            }
            uint8_t proc = 0;
            if (!rxByte(proc, 1000)) {
                Serial.printf("[APDU] timeout waiting proc byte (depth=%d)\n", depth);
                return false;
            }

            if (proc == 0x60) {
                // NULL byte: card asks reader to wait.
                continue;
            }

            // Status word SW1 (0x6X or 0x9X).
            if ((proc & 0xF0) == 0x60 || (proc & 0xF0) == 0x90) {
                uint8_t sw2 = 0;
                if (!rxByte(sw2, 500)) {
                    Serial.printf("[APDU] timeout waiting SW2 after %02X\n", proc);
                    return false;
                }
                sw = static_cast<uint16_t>((static_cast<uint16_t>(proc) << 8) | sw2);

                if (proc == 0x61) {
                    // GET RESPONSE uses the interindustry CLA on the same logical channel.
                    if (!sendingGetResponse) cla = responseCla;
                    sendingGetResponse = true;
                    ins = 0xC0;
                    p1 = 0x00;
                    p2 = 0x00;
                    p3 = sw2;
                    data = nullptr;
                    lc = 0;
                    cmdLen = 5;
                    done = true;
                    break;
                }
                // Some cards use the proprietary class for GET RESPONSE.
                // Only retry on explicit rejection of the class or instruction.
                if (sendingGetResponse && cla != originalCla && (sw == 0x6E00 || sw == 0x6D00) &&
                    receivedThisBlock == 0) {
                    cla = originalCla;
                    done = true;
                    break;
                }
                if (proc == 0x6C && lc == 0) {
                    // Resend command with exact Le = SW2.
                    receivedTotal = blockStart;
                    if (outLen > blockStart) outLen = blockStart;
                    p3 = sw2;
                    done = true;
                    break;
                }
                return !outData || receivedTotal <= outMax;
            }

            if (proc == ins) {
                if (data && sent < lc) {
                    if (g_simUart && SIM_IO_TX_GPIO >= 0) {
                        const size_t rem = lc - sent;
                        uint8_t wireBuf[256];
                        size_t n = (rem > sizeof(wireBuf)) ? sizeof(wireBuf) : rem;
                        for (size_t i = 0; i < n; ++i) wireBuf[i] = encodeByte(data[sent + i], _inverse);
                        uartSetPins(kSimUart, SIM_IO_TX_GPIO, _ioPin, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
                        uart_write_bytes(kSimUart, reinterpret_cast<const char *>(wireBuf), n);
                        uart_wait_tx_done(kSimUart, pdMS_TO_TICKS(100));
                        uart_flush_input(kSimUart);
                        uartSetPins(kSimUart, _ioPin, SIM_IO_TX_GPIO, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
                        sent += n;
                    } else {
                        while (sent < lc) txByte(data[sent++]);
                    }
                } else {
                    while (receivedThisBlock < expectedRx) {
                        uint8_t rx = 0;
                        if (nowUs() >= exchangeDeadlineUs || !rxByte(rx, 500)) return false;
                        if (outData && outLen < outMax) {
                            outData[outLen++] = rx;
                        }
                        ++receivedThisBlock;
                        ++receivedTotal;
                    }
                }
            } else if (proc == static_cast<uint8_t>(~ins)) {
                if (data && sent < lc) {
                    txByte(data[sent++]);
                } else if (receivedThisBlock < expectedRx) {
                    uint8_t rx = 0;
                    if (!rxByte(rx, 500)) return false;
                    if (outData && outLen < outMax) {
                        outData[outLen++] = rx;
                    }
                    ++receivedThisBlock;
                    ++receivedTotal;
                }
            } else {
                Serial.printf("[APDU] unexpected proc byte %02X (ins=%02X)\n", proc, ins);
                return false;
            }
        }

    }

    Serial.printf("[APDU] response chain incomplete ins=%02X SW=%04X bytes=%u\n",
                  ins, sw, static_cast<unsigned>(receivedTotal));
    return false;
}

bool SimIso7816::selectFile(uint16_t fid, uint16_t &sw) {
    const uint8_t cmd[7] = {
        0x00, 0xA4, 0x00, 0x04, 0x02,
        static_cast<uint8_t>(fid >> 8),
        static_cast<uint8_t>(fid & 0xFF)
    };
    size_t respLen = 0;
    return transceiveApdu(cmd, sizeof(cmd), nullptr, 0, respLen, sw) &&
           ((sw == 0x9000) || ((sw >> 8) == 0x61) || ((sw >> 8) == 0x9F));
}

void SimIso7816::decodeBcdDigits(const uint8_t *in, size_t len, bool skipFirstNibble,
                                 char *out, size_t outMax) {
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 1 < outMax; ++i) {
        uint8_t lo = in[i] & 0x0F;
        uint8_t hi = (in[i] >> 4) & 0x0F;
        if (!(i == 0 && skipFirstNibble)) {
            if (lo <= 9 && pos + 1 < outMax) out[pos++] = static_cast<char>('0' + lo);
        }
        if (hi <= 9 && pos + 1 < outMax) out[pos++] = static_cast<char>('0' + hi);
    }
    out[pos] = '\0';
}

bool SimIso7816::readIccid(SimIdentity &id) {
    uint16_t sw = 0;
    if (!selectFile(0x3F00, sw)) return false;
    if (!selectFile(0x2FE2, sw)) return false;

    const uint8_t readCmd[5] = {0x00, 0xB0, 0x00, 0x00, 0x0A};
    uint8_t raw[16] = {0};
    size_t rawLen = 0;
    if (!transceiveApdu(readCmd, sizeof(readCmd), raw, sizeof(raw), rawLen, sw) || sw != 0x9000) {
        return false;
    }
    decodeBcdDigits(raw, rawLen, false, id.iccid, sizeof(id.iccid));
    return id.iccid[0] != '\0';
}

bool SimIso7816::selectUsimAid(SimIdentity &id) {
    uint16_t sw = 0;

    // 1. Prefer reading full USIM AID from EF_DIR (3F00 -> 2F00).
    if (selectFile(0x3F00, sw) && selectFile(0x2F00, sw)) {
        for (uint8_t rec = 1; rec <= 8; ++rec) {
            const uint8_t recCmd[5] = {0x00, 0xB2, rec, 0x04, 0x00};
            uint8_t buf[128] = {0};
            size_t len = 0;
            if (!transceiveApdu(recCmd, sizeof(recCmd), buf, sizeof(buf), len, sw) || sw != 0x9000) {
                break;
            }
            // Look for Application Identifier TLV 0x4F inside 0x61 template.
            for (size_t i = 0; i + 9 < len; ++i) {
                if (buf[i] == 0x4F) {
                    uint8_t aidLen = buf[i + 1];
                    if (aidLen >= 7 && aidLen <= 16 && i + 2 + aidLen <= len &&
                        memcmp(buf + i + 2, "\xA0\x00\x00\x00\x87\x10\x02", 7) == 0) {
                        uint8_t selCmd[5 + 16] = {0x00, 0xA4, 0x04, 0x04, aidLen};
                        memcpy(selCmd + 5, buf + i + 2, aidLen);
                        uint8_t resp[128] = {0};
                        size_t respLen = 0;
                        if (transceiveApdu(selCmd, 5 + aidLen, resp, sizeof(resp), respLen, sw) && sw == 0x9000) {
                            memcpy(id.usimAid, buf + i + 2, aidLen);
                            id.usimAidLen = aidLen;
                            return true;
                        }
                    }
                }
            }
        }
    }

    // 2. Standard 3GPP USIM AID prefix: A0000000871002
    const uint8_t cmd[12] = {
        0x00, 0xA4, 0x04, 0x04, 0x07,
        0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02
    };
    uint8_t resp[128] = {0};
    size_t respLen = 0;
    if (transceiveApdu(cmd, sizeof(cmd), resp, sizeof(resp), respLen, sw) && sw == 0x9000) {
        static const uint8_t kDefaultAid[7] = {0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02};
        memcpy(id.usimAid, kDefaultAid, sizeof(kDefaultAid));
        id.usimAidLen = sizeof(kDefaultAid);
        return true;
    }
    // 3. Fallback: classic GSM DF_GSM (0x7F20)
    return selectFile(0x7F20, sw);
}

bool SimIso7816::readImsi(SimIdentity &id) {
    uint16_t sw = 0;
    if (!selectFile(0x6F07, sw)) return false;

    const uint8_t readCmd[5] = {0x00, 0xB0, 0x00, 0x00, 0x09};
    uint8_t raw[16] = {0};
    size_t rawLen = 0;
    if (!transceiveApdu(readCmd, sizeof(readCmd), raw, sizeof(raw), rawLen, sw) ||
        sw != 0x9000 || rawLen < 2) {
        return false;
    }
    uint8_t imsiBytes = raw[0];
    if (imsiBytes > rawLen - 1) imsiBytes = static_cast<uint8_t>(rawLen - 1);
    decodeBcdDigits(raw + 1, imsiBytes, true, id.imsi, sizeof(id.imsi));

    // Read EF_AD (6FAD) byte 4 for MNC digit length (2 or 3).
    id.mncDigits = 2;
    if (selectFile(0x6FAD, sw)) {
        const uint8_t adCmd[5] = {0x00, 0xB0, 0x00, 0x00, 0x04};
        uint8_t ad[8] = {0};
        size_t adLen = 0;
        if (transceiveApdu(adCmd, sizeof(adCmd), ad, sizeof(ad), adLen, sw) &&
            sw == 0x9000 && adLen >= 4) {
            uint8_t digits = ad[3] & 0x0F;
            if (digits == 2 || digits == 3) {
                id.mncDigits = digits;
            }
        }
    }

    if (strlen(id.imsi) >= 6) {
        memcpy(id.mcc, id.imsi, 3);
        id.mcc[3] = '\0';
        memcpy(id.mnc, id.imsi + 3, id.mncDigits);
        id.mnc[id.mncDigits] = '\0';
        deriveCarrierHosts(id);
    }
    return id.imsi[0] != '\0';
}

bool SimIso7816::readSmsp(SimIdentity &id) {
    uint16_t sw = 0;
    if (!selectFile(0x6F42, sw)) return false;

    // Record 1, try 28 bytes (typical EF_SMSP record length, 6C XX will adjust if different).
    const uint8_t recCmd[5] = {0x00, 0xB2, 0x01, 0x04, 0x1C};
    uint8_t rec[64] = {0};
    size_t recLen = 0;
    if (!transceiveApdu(recCmd, sizeof(recCmd), rec, sizeof(rec), recLen, sw) ||
        sw != 0x9000 || recLen < 28) {
        return false;
    }

    // SC Address sits at offset (recLen - 16) for 12 bytes: [len][TON/NPI][BCD...].
    size_t scOffset = recLen - 16;
    uint8_t scLen = rec[scOffset];
    if (scLen == 0xFF || scLen < 2 || scOffset + 1 + scLen > recLen) {
        return false;
    }
    uint8_t ton = (rec[scOffset + 1] >> 4) & 0x07;
    size_t pos = 0;
    if (ton == 1 && sizeof(id.smsc) > 2) {
        id.smsc[pos++] = '+';
    }
    decodeBcdDigits(rec + scOffset + 2, scLen - 1, false, id.smsc + pos, sizeof(id.smsc) - pos);
    return id.smsc[0] != '\0';
}

bool SimIso7816::verifyPin(const char *pin, uint16_t &sw) {
    if (!pin || pin[0] == '\0') {
        sw = 0x9000;
        return true;
    }
    uint8_t cmd[13] = {0x00, 0x20, 0x00, 0x01, 0x08,
                       0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    size_t len = strlen(pin);
    if (len > 8) len = 8;
    for (size_t i = 0; i < len; ++i) {
        cmd[5 + i] = static_cast<uint8_t>(pin[i]);
    }
    uint8_t resp[8] = {0};
    size_t respLen = 0;
    return transceiveApdu(cmd, sizeof(cmd), resp, sizeof(resp), respLen, sw) && sw == 0x9000;
}

bool SimIso7816::authenticate3g(const uint8_t rand[16], const uint8_t autn[16], SimAuthResult &out) {
    out = SimAuthResult{};
    uint8_t cmd[5 + 34];
    cmd[0] = 0x00;
    cmd[1] = 0x88; // AUTHENTICATE
    cmd[2] = 0x00;
    cmd[3] = 0x81; // 3G security context
    cmd[4] = 34;
    cmd[5] = 16;
    memcpy(cmd + 6, rand, 16);
    cmd[22] = 16;
    memcpy(cmd + 23, autn, 16);

    uint8_t resp[128] = {0};
    size_t respLen = 0;
    if (!transceiveApdu(cmd, sizeof(cmd), resp, sizeof(resp), respLen, out.sw) || out.sw != 0x9000) {
        return false;
    }
    if (respLen < 2) return false;

    if (resp[0] == 0xDB) {
        // Success: [0xDB][resLen][RES][ckLen][CK][ikLen][IK]...
        size_t pos = 1;
        uint8_t resLen = resp[pos++];
        if (resLen > sizeof(out.res) || pos + resLen > respLen) return false;
        memcpy(out.res, resp + pos, resLen);
        out.resLen = resLen;
        pos += resLen;

        if (pos + 1 + 16 > respLen) return false;
        uint8_t ckLen = resp[pos++];
        if (ckLen != 16) return false;
        memcpy(out.ck, resp + pos, 16);
        pos += 16;

        if (pos + 1 + 16 > respLen) return false;
        uint8_t ikLen = resp[pos++];
        if (ikLen != 16) return false;
        memcpy(out.ik, resp + pos, 16);

        out.ok = true;
        return true;
    }

    if (resp[0] == 0xDC) {
        // Sync failure: [0xDC][autsLen][AUTS]
        uint8_t autsLen = resp[1];
        if (autsLen > sizeof(out.auts) || 2 + autsLen > respLen) return false;
        memcpy(out.auts, resp + 2, autsLen);
        out.autsLen = autsLen;
        out.syncFailure = true;
        return true;
    }

    return false;
}

void SimIso7816::deriveCarrierHosts(SimIdentity &id) {
    char mnc3[4] = {0};
    if (id.mncDigits == 2) {
        snprintf(mnc3, sizeof(mnc3), "0%s", id.mnc);
    } else {
        snprintf(mnc3, sizeof(mnc3), "%s", id.mnc);
    }

    if (strlen(EPDG_FQDN_OVERRIDE) > 0) {
        snprintf(id.epdgFqdn, sizeof(id.epdgFqdn), "%s", EPDG_FQDN_OVERRIDE);
    } else {
        snprintf(id.epdgFqdn, sizeof(id.epdgFqdn),
                 "epdg.epc.mnc%s.mcc%s.pub.3gppnetwork.org", mnc3, id.mcc);
    }

    if (strlen(IMS_DOMAIN_OVERRIDE) > 0) {
        snprintf(id.imsDomain, sizeof(id.imsDomain), "%s", IMS_DOMAIN_OVERRIDE);
    } else {
        snprintf(id.imsDomain, sizeof(id.imsDomain),
                 "ims.mnc%s.mcc%s.3gppnetwork.org", mnc3, id.mcc);
    }

    snprintf(id.nai, sizeof(id.nai),
             "0%s@nai.epc.mnc%s.mcc%s.3gppnetwork.org", id.imsi, mnc3, id.mcc);
}

bool SimIso7816::loadIdentity(SimIdentity &id) {
    if (!resetAndReadAtr(id)) return false;
    readIccid(id);
    if (!selectUsimAid(id)) return false;
    if (strlen(SIM_PIN) > 0) {
        uint16_t sw = 0;
        if (!verifyPin(SIM_PIN, sw)) return false;
    }
    bool ok = readImsi(id);
    readSmsp(id);
    return ok;
}
