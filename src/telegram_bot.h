#pragma once

#include <Arduino.h>
#include <stddef.h>
#include <stdint.h>

class TelegramBot {
public:
    using SmsSendCb = bool (*)(const char *to, const char *text);
    using CallDialCb = bool (*)(const char *to);
    using StatusCb = String (*)();
    using TunnelCb = bool (*)(bool start);
    using ProfilesCb = String (*)();
    using SwitchCb = bool (*)(const char *target, String &msgOut);

    bool begin();
    void setCallbacks(SmsSendCb smsCb, CallDialCb callCb, StatusCb statusCb,
                      TunnelCb tunnelCb = nullptr,
                      ProfilesCb profilesCb = nullptr,
                      SwitchCb switchCb = nullptr);

    void poll();
    void queueNotification(const String &text);

    bool saveConfig(bool enabled, const char *botToken, const char *chatId);
    bool startPairing(String &pairUrlOut, String &errorOut);
    bool sendTestMessage(String &errorOut);

    String statusJson() const;

    bool isEnabled() const { return _enabled; }
    bool isConfigured() const { return _botToken[0] != '\0'; }
    bool isPaired() const { return _chatId[0] != '\0'; }
    const char *chatId() const { return _chatId; }
    const char *botUsername() const { return _botUsername; }
    const char *pairCode() const { return _pairCode; }

private:
    bool _mounted = false;
    bool _enabled = false;
    char _botToken[96] = {0};
    char _chatId[32] = {0};
    char _botUsername[48] = {0};
    char _pairCode[16] = {0};
    char _lastError[96] = {0};
    int64_t _updateOffset = 0;
    uint32_t _lastPollMs = 0;
    uint32_t _pollIntervalMs = 8000;
    uint8_t _failStreak = 0;

    static constexpr const char *kPath = "/telegram.tsv";
    static constexpr size_t kQueueMax = 8;
    String _queue[kQueueMax];
    size_t _qHead = 0;
    size_t _qTail = 0;
    size_t _qCount = 0;

    SmsSendCb _smsCb = nullptr;
    CallDialCb _callCb = nullptr;
    StatusCb _statusCb = nullptr;
    TunnelCb _tunnelCb = nullptr;
    ProfilesCb _profilesCb = nullptr;
    SwitchCb _switchCb = nullptr;

    bool load();
    bool save() const;
    bool apiGet(const String &path, String &bodyOut, String &errOut);
    bool sendMessage(const char *chatId, const String &text, String &errOut);
    bool fetchBotUsername(String &errOut);
    void processUpdates(const String &json);

    static String urlEncode(const String &s);
    static String jsonEscape(const char *s);
    static String extractJsonString(const String &json, const char *key, size_t fromPos = 0);
    static int64_t extractJsonInt(const String &json, const char *key, size_t fromPos = 0);
};
