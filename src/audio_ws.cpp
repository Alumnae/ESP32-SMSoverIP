#include "audio_ws.h"

#include <string.h>
#include "mbedtls/base64.h"
#include "mbedtls/sha1.h"

namespace {
constexpr char kWsGuid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

bool computeAcceptKey(const char *clientKey, char *out, size_t outMax) {
    char concat[128];
    int n = snprintf(concat, sizeof(concat), "%s%s", clientKey, kWsGuid);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(concat)) return false;
    uint8_t sha[20];
    mbedtls_sha1(reinterpret_cast<const unsigned char *>(concat), static_cast<size_t>(n), sha);
    size_t b64Len = 0;
    return mbedtls_base64_encode(reinterpret_cast<unsigned char *>(out), outMax, &b64Len, sha, 20) == 0;
}
} // namespace

void AudioWsServer::begin(uint16_t port) {
    if (_started) return;
    _server = WiFiServer(port);
    _server.begin();
    _started = true;
    Serial.printf("[WS-AUDIO] Listening on port %u\n", port);
}

void AudioWsServer::closeClient() {
    if (_client) _client.stop();
    _handshaked = false;
    _rxLen = 0;
    _txBatchLen = 0;
}

bool AudioWsServer::hasClient() {
    return _started && _client && _client.connected() && _handshaked;
}

bool AudioWsServer::doHandshake() {
    String req;
    req.reserve(512);
    uint32_t start = millis();
    while (millis() - start < 400UL) {
        while (_client.available()) {
            char c = static_cast<char>(_client.read());
            req += c;
            if (req.length() > 1200) return false;
            if (req.endsWith("\r\n\r\n")) goto got_hdr;
        }
        delay(1);
    }
    return false;
got_hdr:
    int kIdx = req.indexOf("Sec-WebSocket-Key:");
    if (kIdx < 0) kIdx = req.indexOf("sec-websocket-key:");
    if (kIdx < 0) return false;
    int eol = req.indexOf("\r\n", kIdx);
    if (eol < 0) return false;
    String key = req.substring(kIdx + 18, eol);
    key.trim();
    char accept[64] = {0};
    if (!computeAcceptKey(key.c_str(), accept, sizeof(accept))) return false;
    _client.printf("HTTP/1.1 101 Switching Protocols\r\n"
                   "Upgrade: websocket\r\n"
                   "Connection: Upgrade\r\n"
                   "Sec-WebSocket-Accept: %s\r\n\r\n",
                   accept);
    _handshaked = true;
    _rxLen = 0;
    Serial.println("[WS-AUDIO] Browser connected");
    return true;
}

void AudioWsServer::parseFrames() {
    while (_client.available() && _rxLen < sizeof(_rxBuf)) {
        int b = _client.read();
        if (b < 0) break;
        _rxBuf[_rxLen++] = static_cast<uint8_t>(b);
    }
    while (_rxLen >= 2) {
        uint8_t opcode = _rxBuf[0] & 0x0F;
        bool masked = (_rxBuf[1] & 0x80) != 0;
        size_t payLen = _rxBuf[1] & 0x7F;
        size_t hdr = 2;
        if (payLen == 126) {
            if (_rxLen < 4) return;
            payLen = (static_cast<size_t>(_rxBuf[2]) << 8) | _rxBuf[3];
            hdr = 4;
        } else if (payLen == 127) {
            closeClient();
            return;
        }
        if (masked) hdr += 4;
        if (_rxLen < hdr + payLen) return;

        if (opcode == 0x08) { // CLOSE
            closeClient();
            return;
        }
        if (opcode == 0x09 && _rxLen >= hdr + payLen) { // PING -> PONG
            uint8_t pong[2] = {0x8A, 0x00};
            _client.write(pong, 2);
        } else if (opcode == 0x02 && payLen >= 2) { // BINARY
            uint8_t *p = _rxBuf + hdr;
            if (masked) {
                const uint8_t *mk = _rxBuf + hdr - 4;
                for (size_t i = 0; i < payLen; ++i) p[i] ^= mk[i & 3];
            }
            if (_txCb) {
                // First byte is PT (0 = PCMU u-law)
                _txCb(p + 1, payLen - 1);
            }
        }
        size_t total = hdr + payLen;
        if (total < _rxLen) {
            memmove(_rxBuf, _rxBuf + total, _rxLen - total);
            _rxLen -= total;
        } else {
            _rxLen = 0;
        }
    }
}

void AudioWsServer::poll() {
    if (!_started) return;
    if (_server.hasClient()) {
        WiFiClient incoming = _server.available();
        if (incoming) {
            closeClient();
            _client = incoming;
            _client.setNoDelay(true);
            if (!doHandshake()) closeClient();
        }
    }
    if (!_client || !_client.connected()) {
        if (_handshaked) closeClient();
        return;
    }
    if (_handshaked) parseFrames();
}

void AudioWsServer::sendAudio(uint8_t pt, const uint8_t *g711, size_t len) {
    if (!hasClient() || !g711 || len == 0 || len > 480) return;
    // Batch 5 frames (~800 B = 100 ms) into one TCP write to cut Wi-Fi overhead 5x.
    if (_txBatchLen > 0 && (pt != _txBatchPt || _txBatchLen + len > sizeof(_txBatch))) {
        uint8_t hdr[4];
        size_t payLen = 1 + _txBatchLen;
        hdr[0] = 0x82;
        size_t hLen = 2;
        if (payLen < 126) {
            hdr[1] = static_cast<uint8_t>(payLen);
        } else {
            hdr[1] = 126;
            hdr[2] = static_cast<uint8_t>((payLen >> 8) & 0xFF);
            hdr[3] = static_cast<uint8_t>(payLen & 0xFF);
            hLen = 4;
        }
        uint8_t frame[4 + 1 + sizeof(_txBatch)];
        memcpy(frame, hdr, hLen);
        frame[hLen] = _txBatchPt;
        memcpy(frame + hLen + 1, _txBatch, _txBatchLen);
        _client.write(frame, hLen + payLen);
        _txBatchLen = 0;
    }
    _txBatchPt = pt;
    memcpy(_txBatch + _txBatchLen, g711, len);
    _txBatchLen += len;
    if (_txBatchLen >= 800) flush();
}

void AudioWsServer::flush() {
    if (!hasClient() || _txBatchLen == 0) {
        _txBatchLen = 0;
        return;
    }
    size_t payLen = 1 + _txBatchLen;
    uint8_t frame[4 + 1 + sizeof(_txBatch)];
    size_t hLen = 2;
    frame[0] = 0x82;
    if (payLen < 126) {
        frame[1] = static_cast<uint8_t>(payLen);
    } else {
        frame[1] = 126;
        frame[2] = static_cast<uint8_t>((payLen >> 8) & 0xFF);
        frame[3] = static_cast<uint8_t>(payLen & 0xFF);
        hLen = 4;
    }
    frame[hLen] = _txBatchPt;
    memcpy(frame + hLen + 1, _txBatch, _txBatchLen);
    _client.write(frame, hLen + payLen);
    _txBatchLen = 0;
}
