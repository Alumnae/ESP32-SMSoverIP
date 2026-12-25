#pragma once

#include <Arduino.h>
#include <IPAddress.h>
#include <LittleFS.h>
#include <stddef.h>
#include <stdint.h>

struct VmRecord {
    uint32_t id = 0;
    char timestamp[24] = {0};
    char peer[32] = {0};
    uint8_t pt = 0; // 0 = PCMU (u-law), 8 = PCMA (A-law)
    uint16_t durationSec = 0;
    uint32_t bytes = 0;
};

struct VmConfig {
    bool enabled = false;
    uint16_t maxDurationSec = 30;
    uint16_t autoHangupSec = 5; // 0 = disabled (manual hangup)
    char greetingText[200] = {0};
};

// Standalone VoWiFi Answering Machine (G.711 PCMA/PCMU over RTP, 8 kHz mono).
// Stores raw 8 kHz G.711 in LittleFS (~8 KB/s) and streams standard 16-bit PCM WAV
// to the browser for universal playback (Chrome, Safari, Firefox, Edge).
class VoicemailManager {
public:
    static constexpr uint16_t kRtpLocalPort = 40000;
    static constexpr size_t kMaxRecords = 24;
    static constexpr size_t kMinFreeBytes = 256UL * 1024UL; // Reserve for SMS/configs

    bool begin();
    void saveConfig(bool enabled, uint16_t maxDurationSec, uint16_t autoHangupSec, const char *greetingText);
    const VmConfig &config() const { return _cfg; }
    bool isEnabled() const { return _cfg.enabled; }

    // Parse remote SDP from inbound INVITE: extracts media IP, port, chosen G.711 PT (0 or 8),
    // and a compact summary of offered codecs for diagnostics.
    static bool parseRemoteSdp(const char *sipMsg, IPAddress &ipOut, uint16_t &portOut,
                               uint8_t &chosenPtOut, char *codecsSummary, size_t summaryMax,
                               bool *isAmrOut = nullptr, bool *octetAlignedOut = nullptr);

    // Call lifecycle hooks (invoked from main.cpp).
    bool startSession(const char *peer, const char *timestamp,
                      const IPAddress &remoteIp, uint16_t remotePort, uint8_t pt,
                      bool isAmr = false, bool octetAligned = true);
    void onRtpPacket(const uint8_t *rtp, size_t len, const IPAddress *srcIp = nullptr, uint16_t srcPort = 0);
    // Returns true if session expired (max duration / RTP timeout) and caller should send BYE.
    bool poll(IPAddress &txIpOut, uint16_t &txPortOut, uint8_t *rtpOut, size_t rtpMax, size_t &rtpLenOut);
    bool finishSession(VmRecord *completedOut = nullptr);
    bool isActive() const { return _state != State::IDLE; }
    uint8_t activePt() const { return _activePt; }
    const char *stateName() const;
    uint32_t txPkts() const { return _txPkts; }
    uint32_t rxPkts() const { return _rxPkts; }
    uint32_t decodedPkts() const { return _decodedPkts; }
    const char *lastDiag() const { return _lastDiag; }
    const IPAddress &remoteIp() const { return _remoteIp; }
    uint16_t remotePort() const { return _remotePort; }

    // Greeting upload / reset (stored as raw 8 kHz G.711 u-law in /vm/greeting.ulaw).
    bool hasCustomGreeting() const;
    size_t customGreetingBytes() const;
    bool beginGreetingUpload();
    bool writeGreetingChunk(const uint8_t *data, size_t len);
    bool endGreetingUpload();
    bool clearCustomGreeting();

    // Recording management.
    size_t count() const { return _count; }
    const VmRecord &at(size_t idx) const { return _records[idx]; }
    const VmRecord *findById(uint32_t id) const;
    bool deleteById(uint32_t id);
    String toJson() const;

    // G.711 conversions (ITU-T G.711).
    static int16_t ulawToPcm(uint8_t u);
    static int16_t alawToPcm(uint8_t a);
    static uint8_t pcmToUlaw(int16_t pcm);
    static uint8_t pcmToAlaw(int16_t pcm);
    static uint8_t ulawToAlaw(uint8_t u) { return pcmToAlaw(ulawToPcm(u)); }

    // Write 44-byte RIFF/WAVE PCM 16-bit 8kHz mono header into out[44].
    static void buildWavHeader(uint32_t sampleCount, uint8_t out[44]);
    static void recordPath(uint32_t id, char *out, size_t outMax);

private:
    enum class State : uint8_t { IDLE = 0, GREETING, RECORDING };

    static constexpr const char *kDir = "/vm";
    static constexpr const char *kCfgPath = "/vm/config.tsv";
    static constexpr const char *kIndexPath = "/vm/index.tsv";
    static constexpr const char *kGreetPath = "/vm/greeting.ulaw";

    bool _mounted = false;
    VmConfig _cfg;
    VmRecord _records[kMaxRecords];
    size_t _count = 0;
    uint32_t _nextId = 1;

    State _state = State::IDLE;
    VmRecord _active;
    uint8_t _activePt = 0;
    bool _activeAmr = false;
    bool _activeOctetAligned = true;
    void *_amrEnc = nullptr;
    void *_amrDec = nullptr;
    IPAddress _remoteIp;
    uint16_t _remotePort = 0;
    uint32_t _rtpSsrc = 0;
    uint16_t _rtpSeq = 0;
    uint32_t _rtpTs = 0;
    uint32_t _nextTxMs = 0;
    uint32_t _recStartMs = 0;
    uint32_t _lastRxRtpMs = 0;
    uint32_t _greetSampleIdx = 0;
    File _greetFile;
    File _recFile;
    File _uploadFile;
    size_t _uploadBytes = 0;
    uint8_t _recBuf[512];
    size_t _recBufLen = 0;
    uint8_t _amrSilence[36] = {0};
    size_t _amrSilenceLen = 0;
    uint32_t _txPkts = 0;
    uint32_t _rxPkts = 0;
    uint32_t _decodedPkts = 0;
    bool _loggedRx = false;
    bool _loggedTx = false;
    bool _loggedSym = false;
    char _lastDiag[160] = {0};

    bool loadConfig();
    bool saveConfigFile() const;
    bool loadIndex();
    bool saveIndex() const;
    void ensureSpace();
    void flushRecBuf();
    uint8_t nextGreetingSample(bool &done);
};
