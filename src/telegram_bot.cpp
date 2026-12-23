#include "telegram_bot.h"

#include <LittleFS.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_system.h"

namespace {

constexpr const char *kTgHost = "api.telegram.org";
constexpr uint16_t kTgPort = 443;

String sanitizeField(const char *s, size_t maxLen) {
    String out;
    if (!s) return out;
    for (size_t i = 0; s[i] != '\0' && out.length() < maxLen; ++i) {
        char c = s[i];
        if (c == '\t' || c == '\r' || c == '\n') continue;
        out += c;
    }
    out.trim();
    return out;
}

} // namespace

bool TelegramBot::begin() {
    _mounted = LittleFS.begin(true);
    if (!_mounted) return false;
    load();
    Serial.printf("[TG] Ready: enabled=%d token=%s chatId=%s user=%s\n",
                  _enabled ? 1 : 0,
                  _botToken[0] ? "set" : "empty",
                  _chatId[0] ? _chatId : "-",
                  _botUsername[0] ? _botUsername : "-");
    return true;
}

void TelegramBot::setCallbacks(SmsSendCb smsCb, CallDialCb callCb, StatusCb statusCb,
                               TunnelCb tunnelCb, ProfilesCb profilesCb, SwitchCb switchCb) {
    _smsCb = smsCb;
    _callCb = callCb;
    _statusCb = statusCb;
    _tunnelCb = tunnelCb;
    _profilesCb = profilesCb;
    _switchCb = switchCb;
}

bool TelegramBot::load() {
    if (!_mounted || !LittleFS.exists(kPath)) return false;
    File f = LittleFS.open(kPath, "r");
    if (!f) return false;
    String line = f.readStringUntil('\n');
    f.close();
    line.trim();
    if (line.length() == 0) return false;

    String parts[4];
    int p = 0;
    int start = 0;
    while (p < 4) {
        int tab = line.indexOf('\t', start);
        if (tab < 0) {
            parts[p++] = line.substring(start);
            break;
        }
        parts[p++] = line.substring(start, tab);
        start = tab + 1;
    }
    _enabled = (parts[0] == "1");
    snprintf(_botToken, sizeof(_botToken), "%s", parts[1].c_str());
    snprintf(_chatId, sizeof(_chatId), "%s", parts[2].c_str());
    snprintf(_botUsername, sizeof(_botUsername), "%s", parts[3].c_str());
    return true;
}

bool TelegramBot::save() const {
    if (!_mounted) return false;
    File f = LittleFS.open(kPath, "w");
    if (!f) return false;
    f.printf("%d\t%s\t%s\t%s\n",
             _enabled ? 1 : 0,
             sanitizeField(_botToken, sizeof(_botToken) - 1).c_str(),
             sanitizeField(_chatId, sizeof(_chatId) - 1).c_str(),
             sanitizeField(_botUsername, sizeof(_botUsername) - 1).c_str());
    f.close();
    return true;
}

bool TelegramBot::saveConfig(bool enabled, const char *botToken, const char *chatId) {
    _enabled = enabled;
    if (botToken && botToken[0] != '\0') {
        String t = sanitizeField(botToken, sizeof(_botToken) - 1);
        if (strcmp(_botToken, t.c_str()) != 0) {
            snprintf(_botToken, sizeof(_botToken), "%s", t.c_str());
            _botUsername[0] = '\0';
            _updateOffset = 0;
        }
    }
    if (chatId != nullptr) {
        String c = sanitizeField(chatId, sizeof(_chatId) - 1);
        snprintf(_chatId, sizeof(_chatId), "%s", c.c_str());
    }
    _lastError[0] = '\0';
    return save();
}

String TelegramBot::urlEncode(const String &s) {
    static const char *kHex = "0123456789ABCDEF";
    String out;
    out.reserve(s.length() * 3 / 2);
    for (size_t i = 0; i < s.length(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += kHex[(c >> 4) & 0x0F];
            out += kHex[c & 0x0F];
        }
    }
    return out;
}

String TelegramBot::jsonEscape(const char *s) {
    String out;
    if (!s) return out;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        char c = s[i];
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') {}
        else if (static_cast<unsigned char>(c) >= 0x20) out += c;
    }
    return out;
}

static int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parseHex4(const String &s, size_t pos, uint16_t &outVal) {
    if (pos + 4 > s.length()) return false;
    int h0 = hexDigit(s[pos]);
    int h1 = hexDigit(s[pos + 1]);
    int h2 = hexDigit(s[pos + 2]);
    int h3 = hexDigit(s[pos + 3]);
    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return false;
    outVal = static_cast<uint16_t>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
    return true;
}

static void appendUtf8Cp(String &out, uint32_t cp) {
    if (cp <= 0x7F) {
        out += static_cast<char>(cp);
    } else if (cp <= 0x7FF) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp <= 0xFFFF) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp <= 0x10FFFF) {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

String TelegramBot::extractJsonString(const String &json, const char *key, size_t fromPos) {
    String pat = String("\"") + key + "\":\"";
    int idx = json.indexOf(pat, static_cast<int>(fromPos));
    if (idx < 0) return "";
    size_t pos = static_cast<size_t>(idx) + pat.length();
    String out;
    while (pos < json.length()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.length()) {
            char nxt = json[pos++];
            if (nxt == 'n') out += '\n';
            else if (nxt == 'r') out += '\r';
            else if (nxt == 't') out += '\t';
            else if (nxt == 'u') {
                uint16_t u1 = 0;
                if (parseHex4(json, pos, u1)) {
                    pos += 4;
                    if (u1 >= 0xD800 && u1 <= 0xDBFF && pos + 6 <= json.length() &&
                        json[pos] == '\\' && json[pos + 1] == 'u') {
                        uint16_t u2 = 0;
                        if (parseHex4(json, pos + 2, u2) && u2 >= 0xDC00 && u2 <= 0xDFFF) {
                            pos += 6;
                            uint32_t cp = 0x10000U + ((static_cast<uint32_t>(u1 - 0xD800) << 10) | (u2 - 0xDC00));
                            appendUtf8Cp(out, cp);
                        } else {
                            appendUtf8Cp(out, u1);
                        }
                    } else {
                        appendUtf8Cp(out, u1);
                    }
                } else {
                    out += nxt;
                }
            } else {
                out += nxt;
            }
        } else if (c == '"') {
            break;
        } else {
            out += c;
        }
    }
    return out;
}

int64_t TelegramBot::extractJsonInt(const String &json, const char *key, size_t fromPos) {
    String pat = String("\"") + key + "\":";
    int idx = json.indexOf(pat, static_cast<int>(fromPos));
    if (idx < 0) return 0;
    size_t pos = static_cast<size_t>(idx) + pat.length();
    while (pos < json.length() && json[pos] == ' ') pos++;
    bool neg = false;
    if (pos < json.length() && json[pos] == '-') { neg = true; pos++; }
    int64_t val = 0;
    while (pos < json.length() && json[pos] >= '0' && json[pos] <= '9') {
        val = val * 10 + (json[pos++] - '0');
    }
    return neg ? -val : val;
}

bool TelegramBot::apiGet(const String &path, String &bodyOut, String &errOut) {
    bodyOut = "";
    errOut = "";
    if (_botToken[0] == '\0') { errOut = "Bot token missing"; return false; }
    if (WiFi.status() != WL_CONNECTED) { errOut = "Wi-Fi disconnected"; return false; }

    WiFiClientSecure client;
    client.setInsecure();
    client.setTimeout(2000);
    if (!client.connect(kTgHost, kTgPort, 2000)) {
        errOut = "TLS connect failed";
        return false;
    }

    String req = "GET " + path + " HTTP/1.1\r\nHost: api.telegram.org\r\nConnection: close\r\n\r\n";
    client.print(req);

    uint32_t t0 = millis();
    while (!client.available() && (millis() - t0) < 2000) {
        delay(5);
    }

    String resp;
    resp.reserve(1024);
    while (client.connected() || client.available()) {
        while (client.available() && resp.length() < 4096) {
            resp += static_cast<char>(client.read());
        }
        if ((millis() - t0) > 2500) break;
        delay(2);
    }
    client.stop();

    int hdrEnd = resp.indexOf("\r\n\r\n");
    if (hdrEnd < 0) {
        errOut = "Empty HTTP response";
        return false;
    }
    bodyOut = resp.substring(hdrEnd + 4);
    if (bodyOut.indexOf("\"ok\":true") < 0) {
        String desc = extractJsonString(bodyOut, "description");
        errOut = desc.length() ? desc : "Telegram API error";
        return false;
    }
    return true;
}

bool TelegramBot::fetchBotUsername(String &errOut) {
    String body;
    String path = String("/bot") + _botToken + "/getMe";
    if (!apiGet(path, body, errOut)) return false;
    String user = extractJsonString(body, "username");
    if (user.length() == 0) {
        errOut = "Could not read bot username";
        return false;
    }
    snprintf(_botUsername, sizeof(_botUsername), "%s", user.c_str());
    save();
    return true;
}

bool TelegramBot::startPairing(String &pairUrlOut, String &errorOut) {
    pairUrlOut = "";
    errorOut = "";
    if (_botToken[0] == '\0') {
        errorOut = "Save Bot Token first";
        return false;
    }
    if (_botUsername[0] == '\0' && !fetchBotUsername(errorOut)) {
        snprintf(_lastError, sizeof(_lastError), "%s", errorOut.c_str());
        return false;
    }
    uint32_t r = esp_random() & 0xFFFFFFUL;
    snprintf(_pairCode, sizeof(_pairCode), "%06lX", static_cast<unsigned long>(r));
    _enabled = true;
    save();
    pairUrlOut = String("https://t.me/") + _botUsername + "?start=" + _pairCode;
    return true;
}

bool TelegramBot::sendMessage(const char *chatId, const String &text, String &errOut) {
    if (!chatId || !chatId[0]) { errOut = "Chat ID missing"; return false; }
    String body;
    String path = String("/bot") + _botToken +
                  "/sendMessage?chat_id=" + urlEncode(String(chatId)) +
                  "&text=" + urlEncode(text);
    bool ok = apiGet(path, body, errOut);
    if (!ok) snprintf(_lastError, sizeof(_lastError), "%s", errOut.c_str());
    else _lastError[0] = '\0';
    return ok;
}

bool TelegramBot::sendTestMessage(String &errorOut) {
    if (!isConfigured()) { errorOut = "Bot token missing"; return false; }
    if (!isPaired()) { errorOut = "Not paired (use QR or Chat ID)"; return false; }
    return sendMessage(_chatId, "ESP32-SMSoverIP: Telegram routing OK", errorOut);
}

void TelegramBot::queueNotification(const String &text) {
    if (!_enabled || !isConfigured() || !isPaired()) return;
    if (_qCount == kQueueMax) {
        _qHead = (_qHead + 1) % kQueueMax;
        _qCount--;
    }
    _queue[_qTail] = text;
    _qTail = (_qTail + 1) % kQueueMax;
    _qCount++;
}

void TelegramBot::processUpdates(const String &json) {
    size_t pos = 0;
    while (pos < json.length()) {
        int uIdx = json.indexOf("\"update_id\":", static_cast<int>(pos));
        if (uIdx < 0) break;
        int64_t updateId = extractJsonInt(json, "update_id", static_cast<size_t>(uIdx));
        if (updateId >= _updateOffset) _updateOffset = updateId + 1;

        int nextIdx = json.indexOf("\"update_id\":", uIdx + 12);
        String chunk = (nextIdx > 0) ? json.substring(uIdx, nextIdx) : json.substring(uIdx);

        int chatIdx = chunk.indexOf("\"chat\":{");
        if (chatIdx < 0) {
            pos = static_cast<size_t>(uIdx + 12);
            continue;
        }
        int64_t cidNum = extractJsonInt(chunk, "id", static_cast<size_t>(chatIdx));
        String cidStr = String(static_cast<long long>(cidNum));
        String text = extractJsonString(chunk, "text", static_cast<size_t>(chatIdx));
        text.trim();

        if (cidNum != 0 && text.length() > 0) {
            String err;
            if (_pairCode[0] != '\0' && text.startsWith("/start ")) {
                String code = text.substring(7);
                code.trim();
                if (code.equalsIgnoreCase(_pairCode)) {
                    snprintf(_chatId, sizeof(_chatId), "%s", cidStr.c_str());
                    _pairCode[0] = '\0';
                    _enabled = true;
                    save();
                    sendMessage(_chatId, "Paired with ESP32-SMSoverIP!\nCommands:\n/status\n/start | /stop\n/profiles\n/switch <idx|iccid>\n/sms <num> <text>\n/call <num>", err);
                }
            } else if (_chatId[0] != '\0' && cidStr == String(_chatId)) {
                if (text == "/status" && _statusCb) {
                    sendMessage(_chatId, _statusCb(), err);
                } else if ((text == "/start" || text == "/vowifi_start" || text == "/vowifi start") && _tunnelCb) {
                    bool ok = _tunnelCb(true);
                    sendMessage(_chatId, ok ? "VoWiFi tunnel starting..." : "Failed to start VoWiFi tunnel", err);
                } else if ((text == "/stop" || text == "/vowifi_stop" || text == "/vowifi stop") && _tunnelCb) {
                    _tunnelCb(false);
                    sendMessage(_chatId, "VoWiFi tunnel stopped", err);
                } else if (text == "/profiles" && _profilesCb) {
                    sendMessage(_chatId, _profilesCb(), err);
                } else if (text.startsWith("/switch ") && _switchCb) {
                    String target = text.substring(8);
                    target.trim();
                    String msg;
                    _switchCb(target.c_str(), msg);
                    sendMessage(_chatId, msg, err);
                } else if (text.startsWith("/sms ") && _smsCb) {
                    int sp = text.indexOf(' ', 5);
                    if (sp > 5) {
                        String to = text.substring(5, sp);
                        String msg = text.substring(sp + 1);
                        to.trim(); msg.trim();
                        bool ok = _smsCb(to.c_str(), msg.c_str());
                        sendMessage(_chatId, ok ? "SMS sent over VoWiFi" : "SMS send failed", err);
                    }
                } else if (text.startsWith("/call ") && _callCb) {
                    String to = text.substring(6);
                    to.trim();
                    bool ok = _callCb(to.c_str());
                    sendMessage(_chatId, ok ? "INVITE sent (auto-BYE)" : "Call failed", err);
                }
            }
        }
        pos = (nextIdx > 0) ? static_cast<size_t>(nextIdx) : json.length();
    }
}

void TelegramBot::poll() {
    if (!_enabled || !isConfigured() || WiFi.status() != WL_CONNECTED) return;

    // 1. Flush one queued outbound notification per cycle.
    if (_qCount > 0 && isPaired()) {
        String msg = _queue[_qHead];
        _queue[_qHead] = "";
        _qHead = (_qHead + 1) % kQueueMax;
        _qCount--;
        String err;
        sendMessage(_chatId, msg, err);
        return;
    }

    // 2. Poll incoming updates (pairing / commands) with exponential backoff on TLS errors.
    uint32_t now = millis();
    if ((now - _lastPollMs) < _pollIntervalMs) return;
    _lastPollMs = now;

    String body, err;
    String path = String("/bot") + _botToken + "/getUpdates?limit=5&timeout=0&offset=" + String(static_cast<long long>(_updateOffset));
    if (apiGet(path, body, err)) {
        _failStreak = 0;
        _pollIntervalMs = 8000;
        _lastError[0] = '\0';
        processUpdates(body);
    } else if (err.length() > 0) {
        snprintf(_lastError, sizeof(_lastError), "%s", err.c_str());
        if (_failStreak < 3) _failStreak++;
        _pollIntervalMs = (_failStreak == 1) ? 20000 : (_failStreak == 2 ? 40000 : 60000);
    }
}

String TelegramBot::statusJson() const {
    String pairUrl = "";
    if (_botUsername[0] != '\0' && _pairCode[0] != '\0') {
        pairUrl = String("https://t.me/") + _botUsername + "?start=" + _pairCode;
    }
    return String("{\"enabled\":") + (_enabled ? "true" : "false") +
           ",\"hasToken\":" + (_botToken[0] ? "true" : "false") +
           ",\"chatId\":\"" + jsonEscape(_chatId) + "\"" +
           ",\"botUsername\":\"" + jsonEscape(_botUsername) + "\"" +
           ",\"pairCode\":\"" + jsonEscape(_pairCode) + "\"" +
           ",\"pairUrl\":\"" + jsonEscape(pairUrl.c_str()) + "\"" +
           ",\"lastError\":\"" + jsonEscape(_lastError) + "\"}";
}
