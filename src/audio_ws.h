#pragma once

#include <Arduino.h>
#include <WiFiServer.h>
#include <WiFiClient.h>
#include <stddef.h>
#include <stdint.h>

// Lightweight single-client RFC 6455 binary WebSocket server on port 81.
// Wire format (little overhead, zero TLS on ESP32):
//   ESP32 -> Browser: [pt (1B: 0=PCMU, 8=PCMA), ...g711 samples...]
//   Browser -> ESP32: [pt (1B: 0=PCMU), ...ulaw samples...]
class AudioWsServer {
public:
    using TxCallback = void (*)(const uint8_t *ulaw, size_t len);

    void begin(uint16_t port = 81);
    void setTxCallback(TxCallback cb) { _txCb = cb; }
    void poll();
    bool hasClient();
    void sendAudio(uint8_t pt, const uint8_t *g711, size_t len);
    void flush();

private:
    WiFiServer _server{81};
    WiFiClient _client;
    bool _handshaked = false;
    bool _started = false;
    TxCallback _txCb = nullptr;
    uint8_t _rxBuf[640];
    size_t _rxLen = 0;
    uint8_t _txBatch[800];
    size_t _txBatchLen = 0;
    uint8_t _txBatchPt = 8;

    bool doHandshake();
    void parseFrames();
    void closeClient();
};
