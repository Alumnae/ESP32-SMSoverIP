#include "web_ui.h"

#include <LittleFS.h>
#include <WiFi.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "mbedtls/x509_crt.h"
#include "telegram_bot.h"
#include "voicemail.h"

extern TelegramBot &appTelegram();
extern VoicemailManager &appVoicemail();
extern String appNowTimestamp();
uint8_t g_caUpBuf[4096];
size_t g_caUpLen = 0;

namespace {

static const char kIndexHtml[] PROGMEM = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32-SMSoverIP · eUICC Manager</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --fg:#f1f5f9; --mut:#94a3b8; --acc:#38bdf8; --ok:#22c55e; --bad:#ef4444; --warn:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); padding:16px; }
  .wrap { max-width:960px; margin:0 auto; }
  .app-layout { display:grid; grid-template-columns:minmax(0,3fr) minmax(0,7fr); gap:14px; align-items:start; }
  .page-stage { min-width:0; }
  .keypad { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:6px; max-width:240px; margin-top:12px; }
  .keypad button { min-height:38px; padding:4px; background:#334155; }
  .switch { display:inline-flex; align-items:center; gap:8px; cursor:pointer; }
  .switch input { appearance:none; width:42px; height:24px; border-radius:14px; background:#475569; margin:0; padding:3px; cursor:pointer; }
  .switch input::before { content:""; display:block; width:18px; height:18px; background:white; border-radius:50%; }
  .switch input:checked { background:#15803d; }
  .switch input:checked::before { transform:translateX(18px); }
  .switch input:disabled { opacity:.65; }
  .side-nav { position:sticky; top:12px; background:var(--card); border:1px solid var(--border); border-radius:12px; padding:8px; }
  .nav-button { display:block; width:100%; text-align:left; background:transparent; color:var(--mut); margin:2px 0; }
  .nav-button.active { background:#075985; color:#fff; }
  .page-view { display:none; }
  .page-view.active { display:block; }
  h1 { margin:0 0 4px; font-size:20px; display:flex; align-items:center; gap:8px; }
  .sub { color:var(--mut); font-size:13px; margin-bottom:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:10px; }
  .kv { background:#0b1220; border:1px solid var(--border); border-radius:8px; padding:10px; }
  .kv .k { font-size:11px; color:var(--mut); text-transform:uppercase; letter-spacing:.04em; }
  .kv .v { font-size:13px; font-family:ui-monospace,monospace; word-break:break-all; margin-top:4px; }
  .row { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:12px; }
  button { background:#0284c7; color:#fff; border:none; border-radius:8px; padding:8px 12px; font-size:13px; cursor:pointer; }
  button:hover { filter:brightness(1.1); }
  button.sec { background:#334155; }
  button.ok { background:#16a34a; }
  button.bad { background:#dc2626; }
  button.sm { padding:5px 9px; font-size:12px; }
  table { width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }
  th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); vertical-align:middle; }
  th { color:var(--mut); font-size:11px; text-transform:uppercase; }
  .mono { font-family:ui-monospace,monospace; font-size:12px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }
  .badge.on { background:rgba(34,197,94,.2); color:#4ade80; }
  .badge.off { background:rgba(148,163,184,.18); color:#cbd5e1; }
  input[type=text] { width:100%; padding:9px 10px; border-radius:8px; border:1px solid var(--border); background:#0b1220; color:var(--fg); font-family:ui-monospace,monospace; font-size:13px; }
  pre { background:#0b1220; border:1px solid var(--border); border-radius:8px; padding:10px; font-size:12px; overflow:auto; margin:10px 0 0; }
  #toast { position:fixed; bottom:16px; right:16px; background:#0284c7; color:#fff; padding:10px 14px; border-radius:8px; font-size:13px; display:none; max-width:340px; }
  .fw-footer { color:var(--mut); text-align:center; font-size:11px; padding:14px 0 4px; }
  @media(max-width:720px) {
    body { padding:10px; }
    .app-layout { grid-template-columns:minmax(0,3fr) minmax(0,7fr); gap:8px; }
    .side-nav { position:static; padding:5px; }
    .nav-button { padding:7px 5px; font-size:11px; }
    .card { padding:10px; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px">
    <h1 style="margin:0">ESP32-SMSoverIP <span class="badge on">eUICC LPA</span></h1>
    <select id="langSel" onchange="setLang(this.value)" style="padding:6px 10px;border-radius:8px;border:1px solid var(--border);background:#0b1220;color:var(--fg);font-size:12px">
      <option value="it">Italiano</option>
      <option value="en">English</option>
      <option value="zh-Hans">简体中文</option>
      <option value="zh-Hant">繁體中文</option>
      <option value="fr">Français</option>
      <option value="de">Deutsch</option>
      <option value="ja">日本語</option>
      <option value="es">Español</option>
    </select>
  </div>

  <div class="app-layout">
  <nav class="side-nav" aria-label="Sezioni">
    <button type="button" class="nav-button active" data-page="status" data-i18n="nav_sim">SIM</button>
    <button type="button" class="nav-button" data-page="profiles" data-i18n="nav_profiles">Profiles</button>
    <button type="button" class="nav-button" data-page="vowifi" data-i18n="nav_status">Status</button>
    <button type="button" class="nav-button" data-page="calls" data-i18n="nav_calls">Callings</button>
    <button type="button" class="nav-button" data-page="sms" data-i18n="nav_sms">SMS</button>
    <button type="button" class="nav-button" data-page="telegram" data-i18n="nav_tg">Telegram Bot</button>
    <button type="button" class="nav-button" data-page="carriers" data-i18n="nav_carriers">Carrier Profiles</button>
    <button type="button" class="nav-button" data-page="logs" data-i18n="nav_log">Log</button>
    <button type="button" class="nav-button" data-page="apdu" data-i18n="nav_apdu">APDU Console</button>
  </nav>
  <main class="page-stage">
  <div id="page-status" class="card page-view active">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <strong data-i18n="sim_status">Stato eUICC &amp; SIM attiva</strong>
      <div style="display:flex;gap:8px">
        <button class="sec sm" onclick="resetSim()" data-i18n="btn_reset">Reset &amp; Read USIM</button>
        <button class="sm" onclick="refreshAll()" data-i18n="btn_refresh">Refresh</button>
      </div>
    </div>
    <div class="grid" style="margin-top:12px" id="statusGrid"></div>
  </div>

  <div id="page-profiles" class="card page-view">
    <strong data-i18n="profiles_title">Profili installati</strong>
    <div id="profError" style="color:#f87171;font-size:12px;margin-top:6px"></div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th data-i18n="th_profile">Profilo / Provider</th><th data-i18n="th_iccid">ICCID</th><th data-i18n="th_state">Stato</th><th data-i18n="th_actions">Azioni</th></tr></thead>
        <tbody id="profBody"><tr><td colspan="4" style="color:#94a3b8" data-i18n="loading">Caricamento...</td></tr></tbody>
      </table>
    </div>
  </div>

  <div id="page-vowifi" class="card page-view">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <strong data-i18n="connection_title">Stato VoWiFi</strong>
      <div style="display:flex;gap:8px">
        <label class="switch" aria-label="VoWiFi">
          <input type="checkbox" role="switch" id="vowifiEnabled" onchange="toggleVowifi()" disabled>
          <span id="vowifiToggleText">OFF</span>
        </label>
        <button class="sec sm" onclick="loadConnection()" data-i18n="btn_refresh">Aggiorna</button>
      </div>
    </div>
    <div class="grid" style="margin-top:12px" id="connectionGrid"></div>
    <div class="row">
      <input type="text" id="epdgOverride" data-i18n-ph="ph_epdg" placeholder="ePDG FQDN override (opzionale)">
    </div>
  </div>
  <div id="page-logs" class="card page-view">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <strong data-i18n="log_title">Console Log (SWu / IMS / SIP)</strong>
      <button class="bad sm" onclick="clearConnectionLog()" data-i18n="clear_log">Elimina log</button>
    </div>
    <div id="logStatus" role="status"></div>
    <pre id="vwLog" style="height:60vh;min-height:240px;white-space:pre-wrap;overflow-wrap:anywhere;color:#93c5fd">-</pre>
    <div class="row" style="margin-top:8px">
      <button class="bad sm" onclick="rebootEsp32()" data-i18n="btn_reboot">Riavvia ESP32</button>
    </div>
  </div>
  <div id="page-sms" class="card page-view">
    <strong>SMS over IP</strong>
    <div id="smsError" role="alert" style="color:#f87171;font-size:12px;margin-top:8px"></div>
    <div class="row">
      <input type="text" id="smsTo" placeholder="+393xxxxxxxxx" style="max-width:210px">
      <input type="text" id="smsText" data-i18n-ph="ph_sms_text" placeholder="Testo SMS (GSM-7 / UCS-2)" style="flex:1;min-width:180px">
      <button onclick="sendSms()" data-i18n="btn_send_sms">Send / Encode SMS</button>
    </div>
    <pre id="smsOut" style="display:none"></pre>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;gap:8px;flex-wrap:wrap">
      <strong style="font-size:13px" data-i18n="sms_archive">Archivio SMS (LittleFS)</strong>
      <button class="sec sm" onclick="loadSms()" data-i18n="btn_refresh">Aggiorna</button>
    </div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;gap:8px;flex-wrap:wrap">
      <div style="display:flex;gap:6px;flex-wrap:wrap">
        <a href="/api/sms/export?fmt=csv" style="text-decoration:none"><button class="sec sm" type="button" data-i18n="btn_csv">CSV</button></a>
        <a href="/api/sms/export?fmt=xls" style="text-decoration:none"><button class="sec sm" type="button" data-i18n="btn_excel">Excel</button></a>
        <button class="bad sm" onclick="clearSms()" data-i18n="btn_clear">Svuota tutto</button>
      </div>
    </div>
    <div style="overflow-x:auto;margin-top:6px">
      <table>
        <thead><tr><th data-i18n="th_type">Tipo</th><th data-i18n="th_contact">Contatto</th><th data-i18n="th_time">Ora</th><th data-i18n="th_message">Messaggio</th><th data-i18n="th_delete">Elimina</th></tr></thead>
        <tbody id="smsBody"><tr><td colspan="5" style="color:#94a3b8" data-i18n="no_sms">Nessun SMS salvato.</td></tr></tbody>
      </table>
    </div>
  </div>

  <div id="page-calls" class="card page-view">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <strong data-i18n="calls_title">Chiamate VoWiFi (auto-risposta 5s / dialer auto-BYE)</strong>
      <span class="badge off" id="callStateBadge">IDLE</span>
    </div>
    <div id="callTimerBox" style="display:none;margin:10px 0;padding:12px 14px;border-radius:12px;background:#0f172a;border:1px solid #334155;text-align:center">
      <div id="callTimerPeer" class="mono" style="font-size:15px;color:#e2e8f0;font-weight:600">—</div>
      <div id="callTimerLabel" style="font-size:12px;color:#94a3b8;margin-top:2px">In chiamata…</div>
      <div id="callTimerClock" class="mono" style="font-size:32px;font-weight:700;letter-spacing:1px;color:#22c55e;margin-top:4px">00:00</div>
      <div style="display:flex;justify-content:center;gap:8px;margin-top:10px;flex-wrap:wrap">
        <button type="button" id="btnLiveSpk" class="sec sm" onclick="toggleLiveAudio()">🔊 Audio live</button>
        <button type="button" id="btnLiveMic" class="sec sm" onclick="toggleLiveMic()">🎤 Microfono</button>
      </div>
    </div>
    <div class="row">
      <input type="text" id="callTo" inputmode="tel" autocomplete="off" maxlength="40"
             data-i18n-ph="ph_call_to" aria-label="Numero o codice USSD" placeholder="Numero o codice USSD" style="max-width:240px">
      <button class="ok" onclick="dialCall()" data-i18n="btn_dial">Chiama (auto-BYE)</button>
      <button class="bad" onclick="hangupCall()" data-i18n="btn_hangup">Riaggancia</button>
      <button class="sec sm" onclick="loadCalls()" data-i18n="btn_refresh">Aggiorna</button>
    </div>
    <div id="callKeypad" class="keypad" aria-label="Tastierino"></div>
    <div class="row"><button class="sec sm" onclick="dialKey('+')">+</button>
      <button class="sec sm" onclick="dialKey('⌫')">⌫</button>
      <button onclick="sendUssd(false)" data-i18n="btn_ussd">Invia USSD</button>
      <label style="font-size:12px;display:flex;align-items:center;gap:4px;margin-left:auto"><span data-i18n="vm_max">Max (s)</span>:
        <select id="vmMaxSec" onchange="saveVm()" style="width:110px">
          <option value="0" data-i18n="vm_manual">0s (manuale)</option>
          <option value="5">5s</option>
          <option value="10">10s</option>
          <option value="15">15s</option>
          <option value="30">30s</option>
          <option value="35">35s</option>
          <option value="45">45s</option>
          <option value="50">50s</option>
          <option value="60" selected>60s</option>
          <option value="90">90s</option>
        </select>
      </label></div>
    <pre id="ussdResult" role="status" style="display:none;white-space:pre-wrap"></pre>
    <form id="ussdReplyForm" class="row" style="display:none" onsubmit="event.preventDefault(); sendUssd(true)">
      <input type="text" id="ussdReply" maxlength="80" autocomplete="off" data-i18n-ph="ph_ussd_reply" aria-label="Risposta USSD" placeholder="Risposta USSD">
      <button type="submit" data-i18n="btn_reply">Rispondi</button>
    </form>
    <div style="overflow-x:auto;margin-top:8px">
      <table>
        <thead><tr><th data-i18n="th_type">Tipo</th><th data-i18n="th_number">Numero</th><th data-i18n="th_state">Stato</th><th data-i18n="th_time">Ora</th></tr></thead>
        <tbody id="callBody"><tr><td colspan="4" style="color:#94a3b8" data-i18n="no_calls">Nessuna chiamata registrata.</td></tr></tbody>
      </table>
    </div>
    <hr style="border:0;border-top:1px solid #334155;margin:14px 0">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <strong data-i18n="vm_title">Segreteria VoWiFi</strong>
      <div style="display:flex;gap:8px;align-items:center">
        <label class="switch" aria-label="Segreteria VoWiFi">
          <input type="checkbox" role="switch" id="vmEnabled" onchange="saveVm()">
          <span id="vmToggleText">OFF</span>
        </label>
        <button class="sec sm" onclick="loadVm()" data-i18n="btn_refresh">Aggiorna</button>
      </div>
    </div>
    <div class="row" style="margin-top:6px">
      <span id="vmSpace" style="font-size:12px;color:#94a3b8"></span>
    </div>
    <div class="row" style="margin-top:6px">
      <input type="text" id="vmGreetText" maxlength="190" data-i18n-ph="ph_vm_greet" placeholder="Testo saluto (anteprima TTS nel browser)" style="flex:2;min-width:200px">
      <button class="sec sm" onclick="previewVmTts()" data-i18n="btn_vm_tts">Anteprima TTS</button>
      <label class="sec sm" style="display:inline-flex;align-items:center;padding:6px 10px;border-radius:6px;background:#334155;color:#f1f5f9;font-size:12px;cursor:pointer">
        <span data-i18n="btn_vm_upload">Carica audio</span><input type="file" id="vmGreetFile" accept="audio/*" style="display:none" onchange="uploadVmGreeting(this)">
      </label>
      <button class="bad sm" onclick="resetVmGreeting()" data-i18n="btn_vm_default">Tono default</button>
    </div>
    <div id="vmGreetInfo" style="font-size:12px;color:#94a3b8;margin-top:2px"></div>
    <audio id="vmPlayer" controls style="width:100%;margin-top:8px;display:none"></audio>
    <div style="overflow-x:auto;margin-top:8px">
      <table>
        <thead><tr><th data-i18n="th_sender">Mittente</th><th data-i18n="th_date">Data</th><th data-i18n="th_duration">Durata</th><th data-i18n="th_actions">Azioni</th></tr></thead>
        <tbody id="vmBody"><tr><td colspan="4" style="color:#94a3b8" data-i18n="vm_empty">Nessun messaggio in segreteria.</td></tr></tbody>
      </table>
    </div>
  </div>

  <div id="page-telegram" class="card page-view">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <strong data-i18n="tg_title">Routing Bot Telegram (API / QR)</strong>
      <span class="badge off" id="tgBadge">OFF</span>
    </div>
    <div class="row">
      <input type="text" id="tgToken" data-i18n-ph="ph_tg_token" placeholder="Bot Token (123456:ABC...)" style="flex:2;min-width:220px">
      <input type="text" id="tgChatId" data-i18n-ph="ph_tg_chat" placeholder="Chat ID (auto da QR)" style="flex:1;min-width:140px">
      <label style="font-size:12px;display:flex;align-items:center;gap:4px"><input type="checkbox" id="tgEnabled"> <span data-i18n="tg_on">Attivo</span></label>
    </div>
    <div class="row">
      <button class="sm" onclick="saveTg()" data-i18n="btn_save">Salva</button>
      <button class="ok sm" onclick="pairTg()" data-i18n="tg_pair">Abbina con QR</button>
      <button class="sec sm" onclick="testTg()" data-i18n="tg_test">Test</button>
    </div>
    <div id="tgPairBox" style="display:none;margin-top:10px;background:#0b1220;border:1px solid var(--border);border-radius:8px;padding:10px;align-items:center;gap:12px;flex-wrap:wrap">
      <img id="tgQrImg" alt="QR" style="width:150px;height:150px;border-radius:6px;background:#fff;padding:4px">
      <div style="font-size:12px">
        <div id="tgPairCode" class="mono"></div>
        <a id="tgPairLink" href="#" target="_blank" style="color:#38bdf8;word-break:break-all"></a>
      </div>
    </div>
    <div id="tgErr" style="color:#f87171;font-size:12px;margin-top:6px"></div>
  </div>

  <div id="page-carriers" class="card page-view">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
      <strong data-i18n="carriers_title">Profili operatore (LittleFS, nessun reflash)</strong>
      <button class="sec sm" onclick="loadCarriers()" data-i18n="btn_reload">Ricarica</button>
    </div>
    <form class="row" onsubmit="event.preventDefault(); saveSipImei()">
      <label for="sipImei" data-i18n="sip_imei_label">IMEI SIP del dispositivo</label>
      <input type="text" id="sipImei" inputmode="numeric" pattern="[0-9]{15}" maxlength="15"
             autocomplete="off" data-i18n-ph="ph_imei" placeholder="15 cifre" style="max-width:180px">
      <button class="sec sm" type="submit" data-i18n="btn_save_imei">Salva IMEI</button>
      <span id="sipImeiStatus" role="status"></span>
    </form>
    <div class="row">
      <input type="text" id="cpMcc" placeholder="MCC" style="max-width:70px">
      <input type="text" id="cpMnc" placeholder="MNC" style="max-width:70px">
      <input type="text" id="cpName" data-i18n-ph="ph_cp_name" placeholder="Nome" style="max-width:130px">
      <input type="text" id="cpEpdg" placeholder="ePDG FQDN override" style="min-width:190px">
      <input type="text" id="cpImsDomain" placeholder="IMS domain override" style="min-width:170px">
      <input type="text" id="cpApn" data-i18n-ph="ph_cp_apn" placeholder="APN (ims)" value="ims" style="max-width:100px">
      <input type="text" id="cpPort" placeholder="500/4500" value="500" style="max-width:90px">
      <input type="text" id="cpPcscf" placeholder="P-CSCF attr (20/16384)" value="20" style="max-width:110px">
      <input type="text" id="cpPcscfOverride" placeholder="P-CSCF address override" style="min-width:180px">
      <input type="text" id="cpPani" placeholder="PANI node ID (12 hex)" value="001122334455" style="max-width:150px">
      <input type="text" id="cpSecAlg" placeholder="IPsec auth alg" value="hmac-sha-1-96" style="max-width:140px">
      <input type="text" id="cpSecEalg" placeholder="IPsec enc alg" value="aes-cbc" style="max-width:100px">
      <input type="text" id="cpSmsTarget" placeholder="SMS SIP target (optional)" style="max-width:190px">
      <label for="cpSmsc">SMSC</label>
      <input type="tel" id="cpSmsc" placeholder="Vuoto = SMSC della SIM" maxlength="23" style="max-width:210px">
      <label style="font-size:12px"><input type="checkbox" id="cpCert" checked> CERTREQ</label>
      <label style="font-size:12px"><input type="checkbox" id="cpEap" checked> EAP_ONLY</label>
      <label style="font-size:12px"><input type="checkbox" id="cpInit" checked> INIT_CNT</label>
      <label style="font-size:12px"><input type="checkbox" id="cpSecAgree"> SEC_AGREE initially</label>
      <button class="ok sm" onclick="saveCarrier()" data-i18n="btn_save_prof">Salva profilo</button>
      <button class="sec sm" onclick="newCarrier()" data-i18n="btn_new_clear">Nuovo / Pulisci</button>
    </div>
    <div style="overflow-x:auto;margin-top:8px">
      <table>
        <thead><tr><th data-i18n="th_plmn">PLMN</th><th data-i18n="th_name">Nome</th><th data-i18n="th_apn_port">APN / Porta</th><th data-i18n="th_flags">Flag</th><th>SMS SIP target</th><th></th></tr></thead>
        <tbody id="carrierBody"></tbody>
      </table>
    </div>
    <div style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border)">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <strong style="font-size:13px" data-i18n="ca_title">Certificato CA ePDG (opzionale, DER/PEM)</strong>
        <button class="sec sm" onclick="loadCaCerts()" data-i18n="btn_refresh">Aggiorna</button>
      </div>
      <div class="row" style="margin-top:6px">
        <input type="text" id="caMcc" placeholder="MCC (es. 222)" maxlength="3" style="max-width:110px">
        <input type="text" id="caMnc" placeholder="MNC (es. 01)" maxlength="3" style="max-width:110px">
        <label class="btn sec sm" style="display:inline-flex;align-items:center;padding:6px 10px;border-radius:6px;background:#334155;color:#f1f5f9;cursor:pointer;font-size:12px">
          <span data-i18n="btn_upload_ca">Carica CA (.crt/.pem/.der)</span><input type="file" id="caFile" accept=".crt,.cer,.pem,.der" style="display:none" onchange="uploadCaCert(this)">
        </label>
      </div>
      <div id="caList" style="margin-top:6px;font-size:12px;color:#94a3b8" data-i18n="ca_empty">Nessuna CA personalizzata caricata.</div>
    </div>
  </div>

  <div id="page-apdu" class="card page-view">
    <strong data-i18n="apdu_title">Console APDU (ISO 7816-3 T=0)</strong>
    <div class="row">
      <input type="text" id="apduIn" value="00 A4 04 00 10 A0 00 00 05 59 10 10 FF FF FF FF 89 00 00 01 00" placeholder="HEX APDU">
      <button onclick="sendApdu()" data-i18n="btn_send_apdu">Invia APDU</button>
    </div>
    <pre id="apduOut" data-i18n="apdu_ready">Pronto.</pre>
  </div>
  </main>
  </div>
</div>
<footer class="fw-footer">ESP32-SMSoverIP · Firmware v)HTML" FIRMWARE_VERSION R"HTML(</footer>
<div id="toast"></div>
<script>
function toast(msg, bad) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.style.background = bad ? '#dc2626' : '#0284c7';
  t.style.display = 'block';
  clearTimeout(window._tt);
  window._tt = setTimeout(() => t.style.display = 'none', 3200);
}
function showPage(name) {
  if (!document.getElementById('page-' + name)) name = 'status';
  document.querySelectorAll('.page-view').forEach(el => el.classList.toggle('active', el.id === 'page-' + name));
  document.querySelectorAll('.nav-button').forEach(el => el.classList.toggle('active', el.dataset.page === name));
  localStorage.setItem('activePanel', name);
  if (name === 'profiles') loadProfiles();
  if (name === 'sms') loadSms();
  if (name === 'vowifi') loadConnection();
  if (name === 'logs') loadConnectionLog();
  if (name === 'calls') loadCalls();
  if (name === 'carriers') loadSipImei();
}
document.querySelectorAll('.nav-button').forEach(el => el.addEventListener('click', () => showPage(el.dataset.page)));
function kv(k, v) {
  return `<div class="kv"><div class="k">${k}</div><div class="v">${v || '-'}</div></div>`;
}
async function loadStatus() {
  const r = await fetch('/api/status');
  const s = await r.json();
  document.getElementById('statusGrid').innerHTML = [
    kv('EID', s.eid),
    kv(t('k_spec'), s.specVersion),
    kv(t('k_iccid'), s.iccid),
    kv('IMSI', s.imsi),
    kv('MCC / MNC', (s.mcc && s.mnc) ? `${s.mcc} / ${s.mnc}` : '-'),
    kv('SMSC', s.smsc),
    kv(t('k_epdg_fqdn'), s.epdgFqdn),
    kv(t('k_ims_dom'), s.imsDomain),
    kv(t('k_wifi_ip'), s.ip),
    kv(t('k_heap'), s.freeHeap + ' B'),
    kv('ATR', s.atr),
  ].join('');
}
async function loadProfiles() {
  const body = document.getElementById('profBody');
  const error = document.getElementById('profError');
  body.innerHTML = '<tr><td colspan="4" style="color:#94a3b8">Lettura eUICC in corso…</td></tr>';
  error.textContent = '';
  try {
  const r = await fetch('/api/profiles', { signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const d = await r.json();
  error.textContent = d.error || '';
  if (!d.profiles || d.profiles.length === 0) {
    body.innerHTML = `<tr><td colspan="4" style="color:#94a3b8">${esc(t('no_profiles'))}</td></tr>`;
    return;
  }
  body.innerHTML = d.profiles.map(p => {
    const title = p.nickname || p.name || t('unnamed');
    const sub = p.provider ? `<div style="color:#94a3b8;font-size:12px">${p.provider}</div>` : '';
    const st = p.enabled ? `<span class="badge on">${esc(t('enabled_badge'))}</span>` : `<span class="badge off">${esc(t('disabled_badge'))}</span>`;
    const toggle = p.enabled
      ? `<button class="sec sm" onclick="act('/api/profiles/disable',{iccid:'${p.iccid}'},${JSON.stringify(t('confirm_disable_prof'))})">${esc(t('btn_disable'))}</button>`
      : `<button class="ok sm" onclick="act('/api/profiles/enable',{iccid:'${p.iccid}'},${JSON.stringify(t('confirm_enable_prof'))})">${esc(t('btn_enable'))}</button>`;
    return `<tr>
      <td><div><strong>${title}</strong></div>${sub}</td>
      <td class="mono">${p.iccid}</td>
      <td>${st}</td>
      <td style="white-space:nowrap;display:flex;gap:6px;flex-wrap:wrap">
        ${toggle}
        <button class="sec sm" onclick="renameProfile('${p.iccid}','${title.replace(/'/g,"")}')">Nickname</button>
        <button class="bad sm" onclick="act('/api/profiles/delete',{iccid:'${p.iccid}'},'ELIMINARE definitivamente ${p.iccid}?')">Delete</button>
      </td>
    </tr>`;
  }).join('');
  } catch (e) {
    body.innerHTML = '<tr><td colspan="4" style="color:#94a3b8">Lettura eUICC non riuscita.</td></tr>';
    error.textContent = `Errore caricamento LPA: ${e.message || e}`;
  }
}
async function act(url, params, confirmMsg) {
  if (confirmMsg && !confirm(confirmMsg)) return;
  const r = await fetch(url, { method:'POST', body:new URLSearchParams(params) });
  const d = await r.json();
  toast(d.ok ? (d.message || 'OK') : (d.error || 'Errore'), !d.ok);
  await refreshAll();
}
async function renameProfile(iccid, cur) {
  const name = prompt('Nuovo nickname (max 64 caratteri):', cur);
  if (name === null) return;
  await act('/api/profiles/nickname', { iccid, name });
}
async function resetSim() {
  const r = await fetch('/api/sim/reset', { method:'POST' });
  const d = await r.json();
  toast(d.ok ? 'USIM letta correttamente' : (d.error || 'Reset completato (USIM non trovata)'), !d.ok);
  await loadStatus();
}
async function sendApdu() {
  const hex = document.getElementById('apduIn').value;
  const r = await fetch('/api/apdu', { method:'POST', body:new URLSearchParams({ hex }) });
  const d = await r.json();
  document.getElementById('apduOut').textContent = JSON.stringify(d, null, 2);
}
async function loadConnection() {
  const grid = document.getElementById('connectionGrid');
  try {
    const r = await fetch('/api/vowifi/status');
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    const toggle = document.getElementById('vowifiEnabled');
    if (!vowifiChanging) {
      toggle.checked = d.enabled;
      toggle.disabled = false;
      document.getElementById('vowifiToggleText').textContent = d.enabled ? 'ON' : 'OFF';
    }
    grid.innerHTML = [
      kv(t('k_swu'), d.swuState),
      kv(t('k_epdg_fqdn'), d.epdgFqdn),
      kv(t('k_epdg_ip'), d.epdgIp),
      kv(t('k_inner_ip'), d.innerIp),
      kv(t('k_pcscf'), d.pcscfIp),
      kv(t('k_ims'), d.imsRegistered ? 'YES' : 'NO'),
      kv(t('k_msisdn'), d.msisdn || '-'),
      kv(t('k_txrx'), `${d.txCount} / ${d.rxCount}`),
      kv(t('k_err'), d.lastError),
    ].join('');
  } catch {
    grid.textContent = t('connection_error');
  }
}
let logRevision = 0;
let logClearing = false;
async function loadConnectionLog() {
  if (logClearing) return;
  const revision = ++logRevision;
  const logEl = document.getElementById('vwLog');
  const status = document.getElementById('logStatus');
  try {
    const r = await fetch('/api/log', { cache:'no-store' });
    if (!r.ok) throw new Error();
    const content = await r.text();
    if (revision !== logRevision) return;
    const follow = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 24;
    logEl.textContent = content || '-';
    if (follow) logEl.scrollTop = logEl.scrollHeight;
    status.textContent = r.headers.get('X-Log-Full') === '1' ? t('log_full') : '';
  } catch {
    if (revision === logRevision) status.textContent = t('log_error');
  }
}
async function rebootEsp32() {
  if (!confirm('Riavviare ESP32?')) return;
  try {
    await fetch('/api/system/reboot', { method:'POST' });
    toast('Riavvio ESP32 in corso...');
    setTimeout(() => location.reload(), 6000);
  } catch {
    toast('Errore riavvio ESP32', true);
  }
}
async function clearConnectionLog() {
  if (logClearing || !confirm(t('clear_log_confirm'))) return;
  logClearing = true;
  ++logRevision;
  try {
    const r = await fetch('/api/log/clear', { method:'POST' });
    if (!r.ok) throw new Error();
  } catch {
    toast(t('clear_log_error'), true);
  } finally {
    logClearing = false;
    await loadConnectionLog();
  }
}
let smsLoadSequence = 0;
async function loadSms() {
  const sequence = ++smsLoadSequence;
  const errorEl = document.getElementById('smsError');
  errorEl.textContent = '';
  try {
    const r = await fetch('/api/sms?view=archive');
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    if (sequence !== smsLoadSequence) return;
    const body = document.getElementById('smsBody');
    if (!d.messages || d.messages.length === 0) {
      body.innerHTML = `<tr><td colspan="5" style="color:#94a3b8">${esc(t('no_sms'))}</td></tr>`;
    } else {
      body.innerHTML = d.messages.slice().reverse().map(m => {
        const dirBadge = m.outgoing
          ? (m.delivered ? '<span class="badge on">TX</span>' : '<span class="badge off">TX*</span>')
          : '<span class="badge on">RX</span>';
        return `<tr>
          <td>${dirBadge}</td>
          <td class="mono">${m.peer}</td>
          <td class="mono">${m.timestamp}</td>
          <td>${m.text}</td>
          <td><button class="bad sm" onclick="deleteSms(${m.id})">✕</button></td>
        </tr>`;
      }).join('');
    }
  } catch (e) {
    if (sequence !== smsLoadSequence) return;
    if (errorEl) errorEl.textContent = `Errore caricamento SMS: ${e.message || e}`;
    const body = document.getElementById('smsBody');
    if (body) body.innerHTML = '<tr><td colspan="5" style="color:#f87171">Impossibile caricare l’archivio SMS.</td></tr>';
  }
}
async function deleteSms(id) {
  const r = await fetch('/api/sms/delete', { method:'POST', body:new URLSearchParams({ id }) });
  const d = await r.json();
  toast(d.ok ? 'SMS eliminato' : (d.error || 'Errore'), !d.ok);
  await loadSms();
}
async function clearSms() {
  if (!confirm('Eliminare tutti gli SMS salvati in memoria?')) return;
  await fetch('/api/sms/clear', { method:'POST' });
  toast('Archivio SMS svuotato');
  await loadSms();
}
let vowifiChanging = false;
async function toggleVowifi() {
  const toggle = document.getElementById('vowifiEnabled');
  vowifiChanging = true;
  toggle.disabled = true;
  try {
    const epdg = document.getElementById('epdgOverride').value.trim();
    const action = toggle.checked ? 'start' : 'stop';
    const r = await fetch('/api/vowifi/' + action, { method:'POST', body:new URLSearchParams({ epdg }) });
    const d = await r.json();
    if (!d.ok && !d.enabled) throw new Error(d.error || 'Errore VoWiFi');
  } catch (e) {
    toast(e.message, true);
  } finally {
    vowifiChanging = false;
    await loadConnection();
  }
}
async function sendSms() {
  const to = document.getElementById('smsTo').value.trim();
  const text = document.getElementById('smsText').value;
  const r = await fetch('/api/sms/send', { method:'POST', body:new URLSearchParams({ to, text }) });
  const d = await r.json();
  const out = document.getElementById('smsOut');
  out.style.display = 'block';
  out.textContent = JSON.stringify(d, null, 2);
  toast(d.ok ? (d.sent ? 'SMS inviato via IMS' : 'SMS salvato (codificato)') : (d.error || 'Errore'), !d.ok);
  await loadSms();
}
let callTimerBaseSec = 0;
let callTimerSyncedAt = 0;
let callTimerActive = false;
let callTimerConnected = false;
let callTimerTick = null;
function fmtCallDur(sec) {
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return String(m).padStart(2, '0') + ':' + String(r).padStart(2, '0');
}
function updateCallClock() {
  const clock = document.getElementById('callTimerClock');
  if (!clock || !callTimerActive) return;
  if (!callTimerConnected) {
    clock.textContent = '--:--';
    clock.style.color = '#fbbf24';
    return;
  }
  const el = callTimerBaseSec + Math.floor((Date.now() - callTimerSyncedAt) / 1000);
  clock.textContent = fmtCallDur(el);
  clock.style.color = '#22c55e';
}
async function loadCalls() {
  const r = await fetch('/api/calls');
  const d = await r.json();
  renderUssd(d.ussd);
  const badge = document.getElementById('callStateBadge');
  badge.textContent = d.state + (d.peer ? ' ' + d.peer : '');
  badge.className = 'badge ' + (d.state === 'IDLE' ? 'off' : 'on');
  const box = document.getElementById('callTimerBox');
  if (d.state === 'IDLE') {
    callTimerActive = false;
    callTimerConnected = false;
    if (box) box.style.display = 'none';
    if (callTimerTick) { clearInterval(callTimerTick); callTimerTick = null; }
  } else {
    callTimerActive = true;
    callTimerConnected = !!d.connected;
    callTimerBaseSec = d.elapsedSec || 0;
    callTimerSyncedAt = Date.now();
    if (box) box.style.display = 'block';
    document.getElementById('callTimerPeer').textContent = d.peer || '—';
    document.getElementById('callTimerLabel').textContent =
      d.connected ? (d.state === 'IN_ANSWERED' ? 'In chiamata' : 'In corso (early media)') : 'Chiamata in uscita…';
    updateCallClock();
    if (!callTimerTick) {
      callTimerTick = setInterval(() => {
        updateCallClock();
        if (Math.floor((Date.now() - callTimerSyncedAt) / 1000) >= 2) loadCalls().catch(()=>{});
      }, 1000);
    }
  }
  const body = document.getElementById('callBody');
  if (!d.calls || d.calls.length === 0) {
    body.innerHTML = `<tr><td colspan="4" style="color:#94a3b8">${esc(t('no_calls'))}</td></tr>`;
  } else {
    body.innerHTML = d.calls.slice().reverse().map(c =>
      `<tr><td><span class="badge ${c.outgoing?'on':'off'}">${c.outgoing?'TX':'RX'}</span></td>` +
      `<td class="mono">${c.peer}</td><td class="mono">${c.status}</td><td class="mono">${c.timestamp}</td></tr>`
    ).join('');
  }
}
async function dialCall() {
  const to = document.getElementById('callTo').value.trim();
  if (to.startsWith('*') || to.startsWith('#')) return sendUssd(false);
  const r = await fetch('/api/calls/dial', { method:'POST', body:new URLSearchParams({ to }) });
  const d = await r.json();
  toast(d.ok ? 'INVITE inviato (auto-BYE su risposta)' : (d.error || 'Errore'), !d.ok);
  await loadCalls();
}
function alawToPcmJs(a) {
  a ^= 0x55;
  let t = (a & 0x0F) << 4;
  const seg = (a & 0x70) >> 4;
  if (seg === 0) t += 8;
  else if (seg === 1) t += 0x108;
  else { t += 0x108; t <<= (seg - 1); }
  return (a & 0x80) ? t : -t;
}
function ulawToPcmJs(u) {
  u = (~u) & 0xFF;
  let t = ((u & 0x0F) << 3) + 0x84;
  t <<= ((u & 0x70) >> 4);
  return (u & 0x80) ? (0x84 - t) : (t - 0x84);
}
let liveWs = null, liveCtx = null, liveSpkNode = null;
let liveMicStream = null, liveMicNode = null, liveMicOn = false;
function toggleLiveAudio() {
  const btn = document.getElementById('btnLiveSpk');
  if (liveWs) {
    if (liveMicOn) toggleLiveMic();
    if (liveSpkNode) { liveSpkNode.disconnect(); liveSpkNode = null; }
    liveWs.close();
    liveWs = null;
    if (btn) btn.textContent = '🔊 Audio live';
    toast('Audio live disattivato');
    return;
  }
  if (!liveCtx) liveCtx = new (window.AudioContext || window.webkitAudioContext)();
  if (liveCtx.state === 'suspended') liveCtx.resume();
  // Continuous ring-buffer playback (8 kHz -> device rate, linear interpolation, soft underrun fade).
  const RING = 16000; // 2 s @ 8 kHz
  const ring = new Float32Array(RING);
  let rIdx = 0, wIdx = 0, fill = 0, primed = false;
  let frac = 0, lastS = 0, prevOut = 0;
  const step = 8000.0 / liveCtx.sampleRate;
  if (liveSpkNode) { liveSpkNode.disconnect(); liveSpkNode = null; }
  liveSpkNode = liveCtx.createScriptProcessor(1024, 0, 1);
  liveSpkNode.onaudioprocess = (ev) => {
    const out = ev.outputBuffer.getChannelData(0);
    if (!primed) {
      if (fill >= 1280) primed = true; // 160 ms pre-buffer
      else { out.fill(0); return; }
    }
    for (let i = 0; i < out.length; i++) {
      if (fill > 1) {
        const s0 = ring[rIdx];
        const s1 = ring[(rIdx + 1) % RING];
        prevOut = s0 + (s1 - s0) * frac;
        out[i] = prevOut;
        frac += step;
        while (frac >= 1.0) {
          frac -= 1.0;
          lastS = ring[rIdx];
          rIdx = (rIdx + 1) % RING;
          fill--;
          if (fill <= 1) break;
        }
      } else {
        // Soft exponential fade-out on underrun (zero click/pop)
        prevOut *= 0.92;
        out[i] = prevOut;
        if (Math.abs(prevOut) < 0.0005) primed = false;
      }
    }
  };
  liveSpkNode.connect(liveCtx.destination);
  const wsProto = (location.protocol === 'https:') ? 'wss://' : 'ws://';
  liveWs = new WebSocket(wsProto + location.hostname + ':81/');
  liveWs.binaryType = 'arraybuffer';
  liveWs.onopen = () => {
    if (btn) btn.textContent = '🔊 Audio ON';
    toast('Audio live connesso');
  };
  liveWs.onclose = () => {
    if (liveSpkNode) { liveSpkNode.disconnect(); liveSpkNode = null; }
    liveWs = null;
    if (btn) btn.textContent = '🔊 Audio live';
  };
  liveWs.onerror = () => toast('Errore connessione audio WebSocket (:81)', true);
  let liveRxFrames = 0;
  liveWs.onmessage = (ev) => {
    const bytes = new Uint8Array(ev.data);
    if (bytes.length < 2 || !liveCtx) return;
    if (liveCtx.state === 'suspended') liveCtx.resume().catch(()=>{});
    liveRxFrames++;
    if (btn && (liveRxFrames % 5 === 1)) btn.textContent = '🔊 Audio ON (' + liveRxFrames + ')';
    const pt = bytes[0];
    for (let i = 1; i < bytes.length; i++) {
      const s = ((pt === 8) ? alawToPcmJs(bytes[i]) : ulawToPcmJs(bytes[i])) / 32768.0;
      if (fill < RING - 1) {
        ring[wIdx] = s;
        wIdx = (wIdx + 1) % RING;
        fill++;
      } else {
        rIdx = (rIdx + 1) % RING;
        ring[wIdx] = s;
        wIdx = (wIdx + 1) % RING;
      }
    }
    // Trim excess drift (> 480 ms) so live audio stays snappy.
    if (fill > 3840) {
      const drop = fill - 1600;
      rIdx = (rIdx + drop) % RING;
      fill = 1600;
    }
  };
}
async function toggleLiveMic() {
  const btn = document.getElementById('btnLiveMic');
  if (liveMicOn) {
    liveMicOn = false;
    if (liveMicNode) { liveMicNode.disconnect(); liveMicNode = null; }
    if (liveMicStream) { liveMicStream.getTracks().forEach(tr => tr.stop()); liveMicStream = null; }
    if (btn) btn.textContent = '🎤 Microfono';
    return;
  }
  if (!liveWs || liveWs.readyState !== 1) toggleLiveAudio();
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    toast('Microfono bloccato dal browser su http:// (usa HTTPS o flag Chrome)', true);
    return;
  }
  try {
    liveMicStream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } });
    if (!liveCtx) liveCtx = new (window.AudioContext || window.webkitAudioContext)();
    const src = liveCtx.createMediaStreamSource(liveMicStream);
    const proc = liveCtx.createScriptProcessor(1024, 1, 1);
    const ratio = liveCtx.sampleRate / 8000.0;
    let carry = 0;
    let outChunk = [];
    proc.onaudioprocess = (e) => {
      if (!liveMicOn || !liveWs || liveWs.readyState !== 1) return;
      const inp = e.inputBuffer.getChannelData(0);
      while (carry < inp.length) {
        outChunk.push(pcmToUlawJs(inp[Math.floor(carry)]));
        carry += ratio;
        if (outChunk.length >= 160) {
          const pkt = new Uint8Array(1 + outChunk.length);
          pkt[0] = 0; // PCMU u-law
          pkt.set(outChunk, 1);
          liveWs.send(pkt);
          outChunk = [];
        }
      }
      carry -= inp.length;
    };
    src.connect(proc);
    proc.connect(liveCtx.destination);
    liveMicNode = proc;
    liveMicOn = true;
    if (btn) btn.textContent = '🎤 Mic ON';
    toast('Microfono live attivo');
  } catch (e) {
    toast('Accesso microfono negato o non HTTPS', true);
  }
}
function playLocalDtmf(key) {
  const map = {'1':[697,1209],'2':[697,1336],'3':[697,1477],'4':[770,1209],'5':[770,1336],'6':[770,1477],'7':[852,1209],'8':[852,1336],'9':[852,1477],'*':[941,1209],'0':[941,1336],'#':[941,1477]};
  if (!map[key]) return;
  try {
    if (!liveCtx) liveCtx = new (window.AudioContext || window.webkitAudioContext)();
    if (liveCtx.state === 'suspended') liveCtx.resume();
    const [f1, f2] = map[key];
    const now = liveCtx.currentTime;
    const g = liveCtx.createGain();
    g.gain.setValueAtTime(0.08, now);
    g.connect(liveCtx.destination);
    for (const f of [f1, f2]) {
      const o = liveCtx.createOscillator();
      o.frequency.value = f;
      o.connect(g);
      o.start(now);
      o.stop(now + 0.14);
    }
  } catch {}
}
async function dialKey(key) {
  if (callTimerActive && /^[0-9*#]$/.test(key)) {
    playLocalDtmf(key);
    try {
      const r = await fetch('/api/calls/dtmf', { method:'POST', body:new URLSearchParams({ digit: key }) });
      const d = await r.json();
      toast(d.ok ? ('DTMF ' + key + ' inviato') : (d.error || 'Errore DTMF'), !d.ok);
    } catch { toast('Errore DTMF', true); }
    return;
  }
  const input = document.getElementById('callTo');
  if (key === '⌫') input.value = input.value.slice(0, -1);
  else if (input.value.length < input.maxLength) input.value += key;
}
for (const key of '123456789*0#') {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = key;
  button.onclick = () => dialKey(key);
  document.getElementById('callKeypad').appendChild(button);
}
function renderUssd(ussd) {
  if (!ussd) return;
  const result = document.getElementById('ussdResult');
  result.style.display = ussd.state === 'idle' ? 'none' : '';
  result.textContent = ussd.text || (ussd.state === 'starting' || ussd.state === 'waiting' ? 'In attesa della rete…' : '');
  document.getElementById('ussdReplyForm').style.display = ussd.state === 'prompt' ? 'flex' : 'none';
}
async function sendUssd(reply) {
  const field = document.getElementById(reply ? 'ussdReply' : 'callTo');
  try {
    const r = await fetch('/api/ussd', { method:'POST',
      body:new URLSearchParams({ value: field.value.trim(), reply: reply ? '1' : '0' }) });
    const d = await r.json();
    if (!d.ok) toast(d.error || 'Richiesta USSD non inviata', true);
    if (reply && d.ok) field.value = '';
    renderUssd(d.ussd);
  } catch {
    toast('Impossibile inviare la richiesta USSD', true);
  }
}
async function hangupCall() {
  await fetch('/api/calls/hangup', { method:'POST' });
  toast('Chiamata terminata');
  await loadCalls();
}
function pcmToUlawJs(s) {
  let sign = (s < 0) ? 0x80 : 0;
  let v = Math.min(32635, Math.abs(Math.round(s * 32767))) + 0x84;
  let exp = 7;
  for (let mask = 0x4000; (v & mask) === 0 && exp > 0; exp--, mask >>= 1) {}
  let mant = (v >> (exp + 3)) & 0x0F;
  return (~(sign | (exp << 4) | mant)) & 0xFF;
}
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function selectClosestOpt(id, val) {
  const el = document.getElementById(id);
  if (!el) return;
  let best = el.options[0].value, bestDiff = 9999;
  for (const opt of el.options) {
    const df = Math.abs(parseInt(opt.value, 10) - val);
    if (df < bestDiff) { bestDiff = df; best = opt.value; }
  }
  el.value = best;
}
async function loadVm() {
  try {
    const r = await fetch('/api/vm');
    const d = await r.json();
    const vmEn = !!d.enabled;
    document.getElementById('vmEnabled').checked = vmEn;
    selectClosestOpt('vmMaxSec', d.autoHangupSec === 0 ? 0 : (d.maxDurationSec || 60));
    const gt = document.getElementById('vmGreetText');
    if (document.activeElement !== gt) gt.value = d.greetingText || '';
    const vt = document.getElementById('vmToggleText');
    if (vt) vt.textContent = vmEn ? (d.state === 'IDLE' ? 'ON' : d.state) : 'OFF';
    const freeKb = Math.round((d.freeBytes || 0) / 1024);
    const totKb = Math.round((d.totalBytes || 0) / 1024);
    document.getElementById('vmSpace').textContent = `Spazio libero: ${freeKb} / ${totKb} KB`;
    document.getElementById('vmGreetInfo').textContent = d.hasGreeting
      ? `Saluto personalizzato attivo (${d.greetingSec}s, G.711 8 kHz)`
      : 'Saluto attivo: tono + beep predefinito offline';
    const body = document.getElementById('vmBody');
    if (!d.records || !d.records.length) {
      body.innerHTML = `<tr><td colspan="4" style="color:#94a3b8">${esc(t('vm_empty'))}</td></tr>`;
      return;
    }
    body.innerHTML = d.records.map(m =>
      `<tr><td>${esc(m.peer)}</td><td>${esc(m.timestamp)}</td><td>${m.durationSec}s</td>` +
      `<td><button class="sm" onclick="playVm(${m.id})">${esc(t('btn_play'))}</button> ` +
      `<a class="sec sm" style="padding:4px 8px;border-radius:6px;background:#334155;color:#f1f5f9;text-decoration:none;font-size:12px" href="/api/vm/play?id=${m.id}&dl=1">${esc(t('btn_download'))}</a> ` +
      `<button class="bad sm" onclick="delVm(${m.id})">${esc(t('th_delete'))}</button></td></tr>`
    ).join('');
  } catch (e) { console.error('loadVm:', e); }
}
async function saveVm() {
  const enabled = document.getElementById('vmEnabled').checked ? '1' : '0';
  const sel = parseInt(document.getElementById('vmMaxSec').value || '60', 10);
  const maxSec = String(sel === 0 ? 90 : sel);
  const autoHangupSec = String(sel);
  const greetingText = document.getElementById('vmGreetText').value.trim();
  const r = await fetch('/api/vm/config', { method:'POST', body:new URLSearchParams({ enabled, maxSec, autoHangupSec, greetingText }) });
  const d = await r.json();
  toast(d.ok ? 'Segreteria salvata' : (d.error || 'Errore'), !d.ok);
  await loadVm();
}
function previewVmTts() {
  const txt = document.getElementById('vmGreetText').value.trim();
  if (!txt) { toast('Inserisci un testo per il saluto', true); return; }
  if (!('speechSynthesis' in window)) { toast('TTS non supportato dal browser', true); return; }
  speechSynthesis.cancel();
  const u = new SpeechSynthesisUtterance(txt);
  u.lang = (typeof curLang !== 'undefined' && curLang) ? curLang : 'it-IT';
  speechSynthesis.speak(u);
}
async function uploadVmGreeting(input) {
  const file = input.files && input.files[0];
  input.value = '';
  if (!file) return;
  try {
    toast('Conversione audio a 8 kHz G.711...');
    const arr = await file.arrayBuffer();
    const ac = new (window.AudioContext || window.webkitAudioContext)();
    const decoded = await ac.decodeAudioData(arr);
    const dur = Math.min(decoded.duration, 20);
    const len = Math.max(1, Math.floor(dur * 8000));
    const off = new OfflineAudioContext(1, len, 8000);
    const src = off.createBufferSource();
    src.buffer = decoded;
    src.connect(off.destination);
    src.start();
    const rendered = await off.startRendering();
    const ch = rendered.getChannelData(0);
    const ulaw = new Uint8Array(ch.length);
    for (let i = 0; i < ch.length; i++) ulaw[i] = pcmToUlawJs(ch[i]);
    const fd = new FormData();
    fd.append('file', new Blob([ulaw], { type:'application/octet-stream' }), 'greeting.ulaw');
    const r = await fetch('/api/vm/greeting', { method:'POST', body:fd });
    const d = await r.json();
    toast(d.ok ? 'Saluto caricato' : (d.error || 'Errore upload'), !d.ok);
    await loadVm();
  } catch (e) {
    toast('Errore conversione audio: ' + e.message, true);
  }
}
async function resetVmGreeting() {
  await fetch('/api/vm/greeting', { method:'DELETE' });
  toast('Ripristinato tono predefinito');
  await loadVm();
}
function playVm(id) {
  const p = document.getElementById('vmPlayer');
  p.style.display = 'block';
  p.src = '/api/vm/play?id=' + id + '&t=' + Date.now();
  p.play().catch(() => {});
}
async function delVm(id) {
  await fetch('/api/vm/delete', { method:'POST', body:new URLSearchParams({ id }) });
  toast('Registrazione eliminata');
  await loadVm();
}
async function loadSipImei() {
  const field = document.getElementById('sipImei');
  field.disabled = true;
  try {
    const r = await fetch('/api/ims/imei', { cache:'no-store' });
    if (!r.ok) throw new Error();
    field.value = (await r.json()).imei;
    field.disabled = false;
    document.getElementById('sipImeiStatus').textContent = '';
  } catch {
    document.getElementById('sipImeiStatus').textContent = t('imei_read_err');
  }
}
async function saveSipImei() {
  const field = document.getElementById('sipImei');
  if (field.disabled) return;
  const status = document.getElementById('sipImeiStatus');
  field.disabled = true;
  try {
    const r = await fetch('/api/ims/imei', { method:'POST', body:new URLSearchParams({ imei:field.value }) });
    const d = await r.json();
    status.textContent = d.ok ? 'Salvato. Usato dalla prossima registrazione IMS.' : d.error;
  } catch {
    status.textContent = t('imei_save_err');
  } finally {
    field.disabled = false;
  }
}
async function loadCarriers() {
  const r = await fetch('/api/carriers');
  const d = await r.json();
  window._carrierProfiles = d.profiles || [];
  document.getElementById('carrierBody').innerHTML = window._carrierProfiles.map((c, i) =>
    `<tr>
      <td class="mono">${c.mcc}-${c.mnc}</td>
      <td>${c.name}</td>
      <td class="mono">${c.apn} :${c.initPort} (P${c.pcscfAttrType})</td>
      <td class="mono">${c.useCertReq?'C':'-'}${c.useEapOnly?'E':'-'}${c.useInitialContact?'I':'-'}</td>
      <td class="mono">${c.smsTargetUri || 'SMSC-derived'}</td>
      <td style="white-space:nowrap"><button class="sec sm" onclick="editCarrier(${i})">Modifica</button> <button class="bad sm" onclick="delCarrier('${c.mcc}','${c.mnc}')">✕</button></td>
    </tr>`
  ).join('');
}
function editCarrier(i) {
  const c = (window._carrierProfiles || [])[i];
  if (!c) return;
  const fields = {
    cpMcc:c.mcc, cpMnc:c.mnc, cpName:c.name, cpEpdg:c.epdgFqdn,
    cpImsDomain:c.imsDomain, cpApn:c.apn, cpPort:c.initPort,
    cpPcscf:c.pcscfAttrType, cpPcscfOverride:c.pcscfOverride,
    cpPani:c.paniNodeId, cpSecAlg:c.securityClientAlg,
    cpSecEalg:c.securityClientEalg, cpSmsTarget:c.smsTargetUri, cpSmsc:c.smscOverride
  };
  Object.entries(fields).forEach(([id, value]) => { document.getElementById(id).value = value ?? ''; });
  document.getElementById('cpCert').checked = !!c.useCertReq;
  document.getElementById('cpEap').checked = !!c.useEapOnly;
  document.getElementById('cpInit').checked = !!c.useInitialContact;
  document.getElementById('cpSecAgree').checked = !!c.secAgreeOnInitialRegister;
  document.getElementById('cpName').focus();
}
function newCarrier() {
  ['cpMcc','cpMnc','cpName','cpEpdg','cpImsDomain','cpPcscfOverride','cpSmsTarget','cpSmsc'].forEach(id => document.getElementById(id).value = '');
  document.getElementById('cpApn').value = 'ims';
  document.getElementById('cpPort').value = '500';
  document.getElementById('cpPcscf').value = '20';
  document.getElementById('cpPani').value = '001122334455';
  document.getElementById('cpSecAlg').value = 'hmac-sha-1-96';
  document.getElementById('cpSecEalg').value = 'aes-cbc';
  document.getElementById('cpCert').checked = true;
  document.getElementById('cpEap').checked = true;
  document.getElementById('cpInit').checked = true;
  document.getElementById('cpSecAgree').checked = false;
}
async function loadCaCerts() {
  try {
    const r = await fetch('/api/carriers/ca');
    const d = await r.json();
    const el = document.getElementById('caList');
    if (!d.certs || !d.certs.length) {
      el.textContent = t('ca_empty');
      return;
    }
    el.innerHTML = d.certs.map(c =>
      `<span style="display:inline-flex;align-items:center;gap:6px;margin:2px 8px 2px 0;padding:3px 8px;border:1px solid #334155;border-radius:6px">` +
      `<b>${esc(c.mcc)}-${esc(c.mnc)}</b> (${c.bytes}B) ` +
      `<button class="bad sm" style="padding:2px 6px;font-size:11px" onclick="delCaCert('${esc(c.mcc)}','${esc(c.mnc)}')">Elimina</button></span>`
    ).join('');
  } catch (e) { console.error('loadCaCerts:', e); }
}
async function uploadCaCert(input) {
  const f = input.files && input.files[0];
  input.value = '';
  if (!f) return;
  const mcc = (document.getElementById('caMcc').value || '').trim();
  const mnc = (document.getElementById('caMnc').value || '').trim();
  if (!/^[0-9]{3}$/.test(mcc) || !/^[0-9]{2,3}$/.test(mnc)) {
    toast('Inserisci MCC (3 cifre) e MNC (2-3 cifre)', true);
    return;
  }
  const fd = new FormData();
  fd.append('file', f, f.name);
  const r = await fetch(`/api/carriers/ca?mcc=${encodeURIComponent(mcc)}&mnc=${encodeURIComponent(mnc)}`, { method:'POST', body:fd });
  const d = await r.json();
  toast(d.ok ? `CA ${mcc}-${mnc} salvata in LittleFS` : (d.error || 'Errore CA'), !d.ok);
  await loadCaCerts();
}
async function delCaCert(mcc, mnc) {
  await fetch(`/api/carriers/ca?mcc=${encodeURIComponent(mcc)}&mnc=${encodeURIComponent(mnc)}`, { method:'DELETE' });
  toast(`CA ${mcc}-${mnc} eliminata`);
  await loadCaCerts();
}
async function saveCarrier() {
  const p = new URLSearchParams({
    mcc: document.getElementById('cpMcc').value.trim(),
    mnc: document.getElementById('cpMnc').value.trim(),
    name: document.getElementById('cpName').value.trim(),
    epdgFqdn: document.getElementById('cpEpdg').value.trim(),
    imsDomain: document.getElementById('cpImsDomain').value.trim(),
    apn: document.getElementById('cpApn').value.trim() || 'ims',
    initPort: document.getElementById('cpPort').value.trim() || '500',
    pcscfAttrType: document.getElementById('cpPcscf').value.trim() || '20',
    pcscfOverride: document.getElementById('cpPcscfOverride').value.trim(),
    paniNodeId: document.getElementById('cpPani').value.trim() || '001122334455',
    securityClientAlg: document.getElementById('cpSecAlg').value.trim() || 'hmac-sha-1-96',
    securityClientEalg: document.getElementById('cpSecEalg').value.trim() || 'aes-cbc',
    secAgreeOnInitialRegister: document.getElementById('cpSecAgree').checked ? '1' : '0',
    smsTargetUri: document.getElementById('cpSmsTarget').value.trim(),
    smscOverride: document.getElementById('cpSmsc').value.trim(),
    useCertReq: document.getElementById('cpCert').checked ? '1' : '0',
    useEapOnly: document.getElementById('cpEap').checked ? '1' : '0',
    useInitialContact: document.getElementById('cpInit').checked ? '1' : '0',
  });
  const r = await fetch('/api/carriers/save', { method:'POST', body:p });
  const d = await r.json();
  toast(d.ok ? 'Profilo operatore salvato' : (d.error || 'Errore'), !d.ok);
  await loadCarriers();
}
async function delCarrier(mcc, mnc) {
  await fetch('/api/carriers/delete', { method:'POST', body:new URLSearchParams({ mcc, mnc }) });
  await loadCarriers();
}
const I18N = {
  it: {
    nav_sim:"SIM", nav_profiles:"Profili", nav_status:"Stato", nav_calls:"Chiamate", nav_sms:"SMS", nav_tg:"Bot Telegram", nav_carriers:"Operatori", nav_log:"Log", nav_apdu:"Console APDU",
    loading:"Caricamento...", no_sms:"Nessun SMS salvato.", no_profiles:"Nessun profilo trovato.", unnamed:"(Senza nome)",
    enabled_badge:"ATTIVO", disabled_badge:"DISATTIVO", btn_enable:"Abilita", btn_disable:"Disabilita",
    confirm_disable_prof:"Disabilitare il profilo attivo?", confirm_enable_prof:"Attivare questo profilo (con reset card)?",
    sip_imei_label:"IMEI SIP del dispositivo", ph_imei:"15 cifre", btn_save_imei:"Salva IMEI",
    imei_read_err:"Impossibile leggere l'IMEI SIP.", imei_save_err:"Impossibile salvare l'IMEI SIP.",
    sim_status:"Stato eUICC & SIM attiva", btn_reset:"Reset & Leggi USIM", btn_refresh:"Aggiorna", profiles_title:"Profili installati",
    th_profile:"Profilo / Provider", th_iccid:"ICCID", th_state:"Stato", th_actions:"Azioni",
    connection_title:"Stato VoWiFi", connection_error:"Impossibile leggere lo stato VoWiFi.",
    clear_log:"Elimina log", clear_log_confirm:"Eliminare tutto il log?", clear_log_error:"Impossibile eliminare il log.",
    log_full:"Log pieno (32 KiB). Eliminalo per riprendere la registrazione.", log_error:"Impossibile leggere il log.",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"Avvia VoWiFi", btn_stop:"Ferma", log_title:"Console Log (SWu / IMS / SIP)",
    ph_epdg:"Override FQDN ePDG (opzionale)", ph_sms_text:"Testo SMS (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"Invia SMS",
    sms_archive:"Archivio SMS (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"Svuota tutto",
    th_type:"Tipo", th_contact:"Contatto", th_time:"Ora", th_message:"Messaggio", th_delete:"Elimina", th_number:"Numero",
    calls_title:"Chiamate VoWiFi", btn_dial:"Chiama", btn_hangup:"Riaggancia",
    ph_call_to:"Numero o codice USSD", btn_ussd:"Invia USSD", ph_ussd_reply:"Risposta USSD", btn_reply:"Rispondi", no_calls:"Nessuna chiamata registrata.",
    vm_title:"Segreteria VoWiFi", vm_on:"Attiva", vm_max:"Max (s)", vm_auto_hangup:"Auto-termina (s)", vm_manual:"0s (manuale)",
    ph_vm_greet:"Testo saluto (anteprima TTS nel browser)", btn_vm_tts:"Anteprima TTS", btn_vm_upload:"Carica audio", btn_vm_default:"Tono default",
    th_sender:"Mittente", th_date:"Data", th_duration:"Durata", vm_empty:"Nessun messaggio in segreteria.", btn_play:"Ascolta", btn_download:"Scarica",
    tg_title:"Routing Bot Telegram (API / QR)", tg_on:"Attivo", tg_pair:"Abbina con QR", tg_test:"Test", btn_save:"Salva",
    ph_tg_token:"Bot Token (123456:ABC...)", ph_tg_chat:"Chat ID (auto da QR)",
    carriers_title:"Profili operatore (LittleFS)", btn_reload:"Ricarica", btn_save_prof:"Salva profilo", btn_new_clear:"Nuovo / Pulisci",
    ca_title:"Certificato CA ePDG (opzionale, DER/PEM)", btn_upload_ca:"Carica CA (.crt/.pem/.der)", ca_empty:"Nessuna CA personalizzata caricata.",
    ph_cp_name:"Nome", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"Nome", th_apn_port:"APN / Porta", th_flags:"Flag",
    apdu_title:"Console APDU (ISO 7816-3 T=0)", btn_send_apdu:"Invia APDU", apdu_ready:"Pronto.",
    k_spec:"Spec SGP.22", k_iccid:"ICCID attivo", k_ims_dom:"Dominio IMS", k_wifi_ip:"IP Wi-Fi", k_heap:"Heap libero",
    k_swu:"Stato SWu", k_epdg_fqdn:"ePDG FQDN", k_epdg_ip:"IP ePDG", k_inner_ip:"IP Interno", k_pcscf:"IP P-CSCF",
    k_ims:"Reg. IMS", k_msisdn:"Numero SIM", k_txrx:"TX / RX", k_err:"Ultimo Errore"
  },
  en: {
    nav_sim:"SIM", nav_profiles:"Profiles", nav_status:"Status", nav_calls:"Callings", nav_sms:"SMS", nav_tg:"Telegram Bot", nav_carriers:"Carrier Profiles", nav_log:"Log", nav_apdu:"APDU Console",
    loading:"Loading...", no_sms:"No SMS saved.", no_profiles:"No profiles found.", unnamed:"(Unnamed)",
    enabled_badge:"ENABLED", disabled_badge:"DISABLED", btn_enable:"Enable", btn_disable:"Disable",
    confirm_disable_prof:"Disable the active profile?", confirm_enable_prof:"Enable this profile (resets card)?",
    sip_imei_label:"Device SIP IMEI", ph_imei:"15 digits", btn_save_imei:"Save IMEI",
    imei_read_err:"Could not read SIP IMEI.", imei_save_err:"Could not save SIP IMEI.",
    sim_status:"eUICC & Active SIM Status", btn_reset:"Reset & Read USIM", btn_refresh:"Refresh", profiles_title:"Installed Profiles",
    th_profile:"Profile / Provider", th_iccid:"ICCID", th_state:"Status", th_actions:"Actions",
    connection_title:"VoWiFi Status", connection_error:"Could not load VoWiFi status.",
    clear_log:"Clear log", clear_log_confirm:"Clear the entire log?", clear_log_error:"Could not clear the log.",
    log_full:"Log full (32 KiB). Clear it to resume logging.", log_error:"Could not load the log.",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"Start VoWiFi", btn_stop:"Stop", log_title:"Console Log (SWu / IMS / SIP)",
    ph_epdg:"ePDG FQDN override (optional)", ph_sms_text:"SMS text (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"Send SMS",
    sms_archive:"SMS Archive (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"Clear All",
    th_type:"Type", th_contact:"Contact", th_time:"Time", th_message:"Message", th_delete:"Delete", th_number:"Number",
    calls_title:"VoWiFi Calls", btn_dial:"Call", btn_hangup:"Hang Up",
    ph_call_to:"Number or USSD code", btn_ussd:"Send USSD", ph_ussd_reply:"USSD reply", btn_reply:"Reply", no_calls:"No calls recorded.",
    vm_title:"VoWiFi Voicemail", vm_on:"Enabled", vm_max:"Max (s)", vm_auto_hangup:"Auto-hangup (s)", vm_manual:"0s (manual)",
    ph_vm_greet:"Greeting text (browser TTS preview)", btn_vm_tts:"TTS Preview", btn_vm_upload:"Upload audio", btn_vm_default:"Default tone",
    th_sender:"Sender", th_date:"Date", th_duration:"Duration", vm_empty:"No voicemail messages.", btn_play:"Play", btn_download:"Download",
    tg_title:"Telegram Bot Routing (API / QR)", tg_on:"Enabled", tg_pair:"Pair via QR", tg_test:"Test", btn_save:"Save",
    ph_tg_token:"Bot Token (123456:ABC...)", ph_tg_chat:"Chat ID (auto from QR)",
    carriers_title:"Carrier Profiles (LittleFS)", btn_reload:"Reload", btn_save_prof:"Save Profile", btn_new_clear:"New / Clear",
    ca_title:"ePDG CA Certificate (optional, DER/PEM)", btn_upload_ca:"Upload CA (.crt/.pem/.der)", ca_empty:"No custom CA uploaded.",
    ph_cp_name:"Name", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"Name", th_apn_port:"APN / Port", th_flags:"Flags",
    apdu_title:"APDU Console (ISO 7816-3 T=0)", btn_send_apdu:"Send APDU", apdu_ready:"Ready.",
    k_spec:"SGP.22 Spec", k_iccid:"Active ICCID", k_ims_dom:"IMS Domain", k_wifi_ip:"Wi-Fi IP", k_heap:"Free Heap",
    k_swu:"SWu State", k_epdg_fqdn:"ePDG FQDN", k_epdg_ip:"ePDG IP", k_inner_ip:"Inner IP", k_pcscf:"P-CSCF IP",
    k_ims:"IMS Reg", k_msisdn:"SIM Number", k_txrx:"TX / RX", k_err:"Last Error"
  },
  "zh-Hans": {
    nav_sim:"SIM", nav_profiles:"配置文件", nav_status:"状态", nav_calls:"通话", nav_sms:"短信", nav_tg:"Telegram 机器人", nav_carriers:"运营商配置", nav_log:"日志", nav_apdu:"APDU 控制台",
    loading:"加载中...", no_sms:"暂无短信。", no_profiles:"未找到配置文件。", unnamed:"（未命名）",
    enabled_badge:"已启用", disabled_badge:"已禁用", btn_enable:"启用", btn_disable:"禁用",
    confirm_disable_prof:"禁用当前配置文件？", confirm_enable_prof:"启用此配置文件（将重置卡片）？",
    sip_imei_label:"设备 SIP IMEI", ph_imei:"15 位数字", btn_save_imei:"保存 IMEI",
    imei_read_err:"无法读取 SIP IMEI。", imei_save_err:"无法保存 SIP IMEI。",
    sim_status:"eUICC 与当前 SIM 状态", btn_reset:"复位并读取 USIM", btn_refresh:"刷新", profiles_title:"已安装配置文件",
    th_profile:"配置文件 / 运营商", th_iccid:"ICCID", th_state:"状态", th_actions:"操作",
    connection_title:"VoWiFi 状态", connection_error:"无法读取 VoWiFi 状态。",
    clear_log:"清空日志", clear_log_confirm:"确定清空全部日志？", clear_log_error:"无法清空日志。",
    log_full:"日志已满 (32 KiB)，请清空后继续记录。", log_error:"无法读取日志。",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"启动 VoWiFi", btn_stop:"停止", log_title:"运行日志 (SWu / IMS / SIP)",
    ph_epdg:"ePDG FQDN 覆盖（可选）", ph_sms_text:"短信内容 (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"发送短信",
    sms_archive:"短信记录 (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"清空",
    th_type:"类型", th_contact:"联系人", th_time:"时间", th_message:"内容", th_delete:"删除", th_number:"号码",
    calls_title:"VoWiFi 通话", btn_dial:"拨打", btn_hangup:"挂断",
    ph_call_to:"号码或 USSD 代码", btn_ussd:"发送 USSD", ph_ussd_reply:"USSD 回复", btn_reply:"回复", no_calls:"暂无通话记录。",
    vm_title:"VoWiFi 语音信箱", vm_on:"启用", vm_max:"最长 (秒)", vm_auto_hangup:"自动挂断 (秒)", vm_manual:"0秒（手动）",
    ph_vm_greet:"问候语文本（浏览器 TTS 预览）", btn_vm_tts:"TTS 预览", btn_vm_upload:"上传音频", btn_vm_default:"默认提示音",
    th_sender:"主叫", th_date:"日期", th_duration:"时长", vm_empty:"暂无语音留言。", btn_play:"播放", btn_download:"下载",
    tg_title:"Telegram 机器人路由 (API / 二维码)", tg_on:"启用", tg_pair:"二维码配对", tg_test:"测试", btn_save:"保存",
    ph_tg_token:"Bot Token (123456:ABC...)", ph_tg_chat:"Chat ID（扫码自动填入）",
    carriers_title:"运营商配置 (LittleFS)", btn_reload:"重新加载", btn_save_prof:"保存配置", btn_new_clear:"新建 / 清空",
    ca_title:"ePDG CA 证书（可选，DER/PEM）", btn_upload_ca:"上传 CA (.crt/.pem/.der)", ca_empty:"未上传自定义 CA 证书。",
    ph_cp_name:"名称", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"名称", th_apn_port:"APN / 端口", th_flags:"标志",
    apdu_title:"APDU 控制台 (ISO 7816-3 T=0)", btn_send_apdu:"发送 APDU", apdu_ready:"就绪。",
    k_spec:"SGP.22 版本", k_iccid:"当前 ICCID", k_ims_dom:"IMS 域名", k_wifi_ip:"Wi-Fi IP", k_heap:"可用内存",
    k_swu:"SWu 状态", k_epdg_fqdn:"ePDG 域名", k_epdg_ip:"ePDG IP", k_inner_ip:"内网 IP", k_pcscf:"P-CSCF IP",
    k_ims:"IMS 注册", k_msisdn:"本机号码", k_txrx:"发送 / 接收", k_err:"最近错误"
  },
  "zh-Hant": {
    nav_sim:"SIM", nav_profiles:"設定檔", nav_status:"狀態", nav_calls:"通話", nav_sms:"簡訊", nav_tg:"Telegram 機器人", nav_carriers:"電信商設定", nav_log:"紀錄", nav_apdu:"APDU 主控台",
    loading:"載入中...", no_sms:"尚無簡訊。", no_profiles:"找不到設定檔。", unnamed:"（未命名）",
    enabled_badge:"已啟用", disabled_badge:"已停用", btn_enable:"啟用", btn_disable:"停用",
    confirm_disable_prof:"停用目前設定檔？", confirm_enable_prof:"啟用此設定檔（將重設卡片）？",
    sip_imei_label:"裝置 SIP IMEI", ph_imei:"15 位數字", btn_save_imei:"儲存 IMEI",
    imei_read_err:"無法讀取 SIP IMEI。", imei_save_err:"無法儲存 SIP IMEI。",
    sim_status:"eUICC 與目前 SIM 狀態", btn_reset:"重設並讀取 USIM", btn_refresh:"重新整理", profiles_title:"已安裝設定檔",
    th_profile:"設定檔 / 電信商", th_iccid:"ICCID", th_state:"狀態", th_actions:"操作",
    connection_title:"VoWiFi 狀態", connection_error:"無法讀取 VoWiFi 狀態。",
    clear_log:"清空紀錄", clear_log_confirm:"確定清空全部紀錄？", clear_log_error:"無法清空紀錄。",
    log_full:"紀錄已滿 (32 KiB)，請清空後繼續記錄。", log_error:"無法讀取紀錄。",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"啟動 VoWiFi", btn_stop:"停止", log_title:"執行紀錄 (SWu / IMS / SIP)",
    ph_epdg:"ePDG FQDN 覆寫（選填）", ph_sms_text:"簡訊內容 (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"傳送簡訊",
    sms_archive:"簡訊紀錄 (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"清空",
    th_type:"類型", th_contact:"聯絡人", th_time:"時間", th_message:"內容", th_delete:"刪除", th_number:"號碼",
    calls_title:"VoWiFi 通話", btn_dial:"撥打", btn_hangup:"掛斷",
    ph_call_to:"號碼或 USSD 代碼", btn_ussd:"傳送 USSD", ph_ussd_reply:"USSD 回覆", btn_reply:"回覆", no_calls:"尚無通話紀錄。",
    vm_title:"VoWiFi 語音信箱", vm_on:"啟用", vm_max:"最長 (秒)", vm_auto_hangup:"自動掛斷 (秒)", vm_manual:"0秒（手動）",
    ph_vm_greet:"問候語文字（瀏覽器 TTS 預覽）", btn_vm_tts:"TTS 預覽", btn_vm_upload:"上傳音訊", btn_vm_default:"預設提示音",
    th_sender:"來電", th_date:"日期", th_duration:"長度", vm_empty:"尚無語音留言。", btn_play:"播放", btn_download:"下載",
    tg_title:"Telegram 機器人路由 (API / QR)", tg_on:"啟用", tg_pair:"QR 配對", tg_test:"測試", btn_save:"儲存",
    ph_tg_token:"Bot Token (123456:ABC...)", ph_tg_chat:"Chat ID（掃碼自動填入）",
    carriers_title:"電信商設定 (LittleFS)", btn_reload:"重新載入", btn_save_prof:"儲存設定", btn_new_clear:"新增 / 清空",
    ca_title:"ePDG CA 憑證（選填，DER/PEM）", btn_upload_ca:"上傳 CA (.crt/.pem/.der)", ca_empty:"尚未上傳自訂 CA 憑證。",
    ph_cp_name:"名稱", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"名稱", th_apn_port:"APN / 連接埠", th_flags:"旗標",
    apdu_title:"APDU 主控台 (ISO 7816-3 T=0)", btn_send_apdu:"傳送 APDU", apdu_ready:"就緒。",
    k_spec:"SGP.22 版本", k_iccid:"目前 ICCID", k_ims_dom:"IMS 網域", k_wifi_ip:"Wi-Fi IP", k_heap:"可用記憶體",
    k_swu:"SWu 狀態", k_epdg_fqdn:"ePDG 網域", k_epdg_ip:"ePDG IP", k_inner_ip:"內網 IP", k_pcscf:"P-CSCF IP",
    k_ims:"IMS 註冊", k_msisdn:"門號", k_txrx:"傳送 / 接收", k_err:"最近錯誤"
  },
  fr: {
    nav_sim:"SIM", nav_profiles:"Profils", nav_status:"État", nav_calls:"Appels", nav_sms:"SMS", nav_tg:"Bot Telegram", nav_carriers:"Opérateurs", nav_log:"Journal", nav_apdu:"Console APDU",
    loading:"Chargement...", no_sms:"Aucun SMS enregistré.", no_profiles:"Aucun profil trouvé.", unnamed:"(Sans nom)",
    enabled_badge:"ACTIF", disabled_badge:"INACTIF", btn_enable:"Activer", btn_disable:"Désactiver",
    confirm_disable_prof:"Désactiver le profil actif ?", confirm_enable_prof:"Activer ce profil (réinitialise la carte) ?",
    sip_imei_label:"IMEI SIP de l'appareil", ph_imei:"15 chiffres", btn_save_imei:"Enregistrer IMEI",
    imei_read_err:"Impossible de lire l'IMEI SIP.", imei_save_err:"Impossible d'enregistrer l'IMEI SIP.",
    sim_status:"État eUICC & SIM active", btn_reset:"Réinit. USIM", btn_refresh:"Actualiser", profiles_title:"Profils installés",
    th_profile:"Profil / Opérateur", th_iccid:"ICCID", th_state:"État", th_actions:"Actions",
    connection_title:"État VoWiFi", connection_error:"Impossible de lire l'état VoWiFi.",
    clear_log:"Effacer le journal", clear_log_confirm:"Effacer tout le journal ?", clear_log_error:"Impossible d'effacer le journal.",
    log_full:"Journal plein (32 KiB). Effacez-le pour reprendre.", log_error:"Impossible de lire le journal.",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"Démarrer VoWiFi", btn_stop:"Arrêter", log_title:"Journal Console (SWu / IMS / SIP)",
    ph_epdg:"FQDN ePDG personnalisé (optionnel)", ph_sms_text:"Texte SMS (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"Envoyer SMS",
    sms_archive:"Archive SMS (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"Tout effacer",
    th_type:"Type", th_contact:"Contact", th_time:"Heure", th_message:"Message", th_delete:"Supprimer", th_number:"Numéro",
    calls_title:"Appels VoWiFi", btn_dial:"Appeler", btn_hangup:"Raccrocher",
    ph_call_to:"Numéro ou code USSD", btn_ussd:"Envoyer USSD", ph_ussd_reply:"Réponse USSD", btn_reply:"Répondre", no_calls:"Aucun appel enregistré.",
    vm_title:"Messagerie VoWiFi", vm_on:"Active", vm_max:"Max (s)", vm_auto_hangup:"Raccrochage auto (s)", vm_manual:"0s (manuel)",
    ph_vm_greet:"Texte d'accueil (aperçu TTS)", btn_vm_tts:"Aperçu TTS", btn_vm_upload:"Importer audio", btn_vm_default:"Bip par défaut",
    th_sender:"Expéditeur", th_date:"Date", th_duration:"Durée", vm_empty:"Aucun message vocal.", btn_play:"Écouter", btn_download:"Télécharger",
    tg_title:"Routage Bot Telegram (API / QR)", tg_on:"Actif", tg_pair:"Associer QR", tg_test:"Test", btn_save:"Enregistrer",
    ph_tg_token:"Token Bot (123456:ABC...)", ph_tg_chat:"Chat ID (auto depuis QR)",
    carriers_title:"Profils opérateur (LittleFS)", btn_reload:"Recharger", btn_save_prof:"Enregistrer", btn_new_clear:"Nouveau / Vider",
    ca_title:"Certificat CA ePDG (optionnel, DER/PEM)", btn_upload_ca:"Importer CA (.crt/.pem/.der)", ca_empty:"Aucune CA personnalisée.",
    ph_cp_name:"Nom", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"Nom", th_apn_port:"APN / Port", th_flags:"Drapeaux",
    apdu_title:"Console APDU (ISO 7816-3 T=0)", btn_send_apdu:"Envoyer APDU", apdu_ready:"Prêt.",
    k_spec:"Spec SGP.22", k_iccid:"ICCID actif", k_ims_dom:"Domaine IMS", k_wifi_ip:"IP Wi-Fi", k_heap:"Mémoire libre",
    k_swu:"État SWu", k_epdg_fqdn:"FQDN ePDG", k_epdg_ip:"IP ePDG", k_inner_ip:"IP Interne", k_pcscf:"IP P-CSCF",
    k_ims:"Enreg. IMS", k_msisdn:"Numéro SIM", k_txrx:"TX / RX", k_err:"Dernière erreur"
  },
  de: {
    nav_sim:"SIM", nav_profiles:"Profile", nav_status:"Status", nav_calls:"Anrufe", nav_sms:"SMS", nav_tg:"Telegram-Bot", nav_carriers:"Betreiber", nav_log:"Protokoll", nav_apdu:"APDU-Konsole",
    loading:"Laden...", no_sms:"Keine SMS gespeichert.", no_profiles:"Keine Profile gefunden.", unnamed:"(Unbenannt)",
    enabled_badge:"AKTIV", disabled_badge:"INAKTIV", btn_enable:"Aktivieren", btn_disable:"Deaktivieren",
    confirm_disable_prof:"Aktives Profil deaktivieren?", confirm_enable_prof:"Dieses Profil aktivieren (Karte zurücksetzen)?",
    sip_imei_label:"Geräte-SIP-IMEI", ph_imei:"15 Ziffern", btn_save_imei:"IMEI speichern",
    imei_read_err:"SIP-IMEI konnte nicht gelesen werden.", imei_save_err:"SIP-IMEI konnte nicht gespeichert werden.",
    sim_status:"eUICC & aktive SIM", btn_reset:"USIM zurücksetzen", btn_refresh:"Aktualisieren", profiles_title:"Installierte Profile",
    th_profile:"Profil / Anbieter", th_iccid:"ICCID", th_state:"Status", th_actions:"Aktionen",
    connection_title:"VoWiFi-Status", connection_error:"VoWiFi-Status konnte nicht geladen werden.",
    clear_log:"Protokoll löschen", clear_log_confirm:"Gesamtes Protokoll löschen?", clear_log_error:"Protokoll konnte nicht gelöscht werden.",
    log_full:"Protokoll voll (32 KiB). Löschen zum Fortfahren.", log_error:"Protokoll konnte nicht geladen werden.",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"VoWiFi starten", btn_stop:"Stoppen", log_title:"Konsolenprotokoll (SWu / IMS / SIP)",
    ph_epdg:"ePDG-FQDN überschreiben (optional)", ph_sms_text:"SMS-Text (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"SMS senden",
    sms_archive:"SMS-Archiv (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"Alle löschen",
    th_type:"Typ", th_contact:"Kontakt", th_time:"Zeit", th_message:"Nachricht", th_delete:"Löschen", th_number:"Nummer",
    calls_title:"VoWiFi-Anrufe", btn_dial:"Anrufen", btn_hangup:"Auflegen",
    ph_call_to:"Nummer oder USSD-Code", btn_ussd:"USSD senden", ph_ussd_reply:"USSD-Antwort", btn_reply:"Antworten", no_calls:"Keine Anrufe gespeichert.",
    vm_title:"VoWiFi-Mailbox", vm_on:"Aktiv", vm_max:"Max (s)", vm_auto_hangup:"Auto-Auflegen (s)", vm_manual:"0s (manuell)",
    ph_vm_greet:"Ansagetext (Browser-TTS)", btn_vm_tts:"TTS-Vorschau", btn_vm_upload:"Audio laden", btn_vm_default:"Standardton",
    th_sender:"Absender", th_date:"Datum", th_duration:"Dauer", vm_empty:"Keine Sprachnachrichten.", btn_play:"Anhören", btn_download:"Download",
    tg_title:"Telegram-Bot-Routing (API / QR)", tg_on:"Aktiv", tg_pair:"Per QR koppeln", tg_test:"Test", btn_save:"Speichern",
    ph_tg_token:"Bot-Token (123456:ABC...)", ph_tg_chat:"Chat-ID (auto per QR)",
    carriers_title:"Netzbetreiberprofile (LittleFS)", btn_reload:"Neu laden", btn_save_prof:"Profil speichern", btn_new_clear:"Neu / Leeren",
    ca_title:"ePDG CA-Zertifikat (optional, DER/PEM)", btn_upload_ca:"CA hochladen (.crt/.pem/.der)", ca_empty:"Keine eigene CA hochgeladen.",
    ph_cp_name:"Name", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"Name", th_apn_port:"APN / Port", th_flags:"Flags",
    apdu_title:"APDU-Konsole (ISO 7816-3 T=0)", btn_send_apdu:"APDU senden", apdu_ready:"Bereit.",
    k_spec:"SGP.22-Spec", k_iccid:"Aktive ICCID", k_ims_dom:"IMS-Domain", k_wifi_ip:"WLAN-IP", k_heap:"Freier Heap",
    k_swu:"SWu-Status", k_epdg_fqdn:"ePDG-FQDN", k_epdg_ip:"ePDG-IP", k_inner_ip:"Interne IP", k_pcscf:"P-CSCF-IP",
    k_ims:"IMS-Reg.", k_msisdn:"SIM-Nummer", k_txrx:"TX / RX", k_err:"Letzter Fehler"
  },
  ja: {
    nav_sim:"SIM", nav_profiles:"プロファイル", nav_status:"状態", nav_calls:"通話", nav_sms:"SMS", nav_tg:"Telegram Bot", nav_carriers:"キャリア設定", nav_log:"ログ", nav_apdu:"APDU コンソール",
    loading:"読み込み中...", no_sms:"保存された SMS はありません。", no_profiles:"プロファイルが見つかりません。", unnamed:"（名称未設定）",
    enabled_badge:"有効", disabled_badge:"無効", btn_enable:"有効化", btn_disable:"無効化",
    confirm_disable_prof:"有効なプロファイルを無効にしますか？", confirm_enable_prof:"このプロファイルを有効にしますか（カードリセット）？",
    sip_imei_label:"デバイス SIP IMEI", ph_imei:"15 桁", btn_save_imei:"IMEI を保存",
    imei_read_err:"SIP IMEI を読み取れません。", imei_save_err:"SIP IMEI を保存できません。",
    sim_status:"eUICC・SIM 状態", btn_reset:"USIM リセット", btn_refresh:"更新", profiles_title:"プロファイル一覧",
    th_profile:"プロファイル / キャリア", th_iccid:"ICCID", th_state:"状態", th_actions:"操作",
    connection_title:"VoWiFi 状態", connection_error:"VoWiFi 状態を取得できません。",
    clear_log:"ログ削除", clear_log_confirm:"ログをすべて削除しますか？", clear_log_error:"ログを削除できません。",
    log_full:"ログ容量上限 (32 KiB)。削除して再開してください。", log_error:"ログを読み込めません。",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"VoWiFi 開始", btn_stop:"停止", log_title:"コンソールログ (SWu / IMS / SIP)",
    ph_epdg:"ePDG FQDN 指定（任意）", ph_sms_text:"SMS 本文 (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"SMS 送信",
    sms_archive:"SMS 保存履歴 (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"全削除",
    th_type:"種別", th_contact:"宛先", th_time:"時刻", th_message:"本文", th_delete:"削除", th_number:"番号",
    calls_title:"VoWiFi 通話", btn_dial:"発信", btn_hangup:"切断",
    ph_call_to:"番号または USSD コード", btn_ussd:"USSD 送信", ph_ussd_reply:"USSD 返信", btn_reply:"返信", no_calls:"通話履歴はありません。",
    vm_title:"VoWiFi 留守番電話", vm_on:"有効", vm_max:"最大 (秒)", vm_auto_hangup:"自動切断 (秒)", vm_manual:"0秒（手動）",
    ph_vm_greet:"応答メッセージ（ブラウザ TTS）", btn_vm_tts:"TTS 試聴", btn_vm_upload:"音声読込", btn_vm_default:"標準トーン",
    th_sender:"発信者", th_date:"日時", th_duration:"時間", vm_empty:"録音はありません。", btn_play:"再生", btn_download:"保存",
    tg_title:"Telegram Bot ルーティング (API / QR)", tg_on:"有効", tg_pair:"QR ペアリング", tg_test:"テスト", btn_save:"保存",
    ph_tg_token:"Bot トークン (123456:ABC...)", ph_tg_chat:"Chat ID（QRで自動取得）",
    carriers_title:"キャリア設定 (LittleFS)", btn_reload:"再読込", btn_save_prof:"設定を保存", btn_new_clear:"新規 / クリア",
    ca_title:"ePDG CA 証明書（任意・DER/PEM）", btn_upload_ca:"CA アップロード (.crt/.pem/.der)", ca_empty:"カスタム CA は未登録です。",
    ph_cp_name:"名前", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"名前", th_apn_port:"APN / ポート", th_flags:"フラグ",
    apdu_title:"APDU コンソール (ISO 7816-3 T=0)", btn_send_apdu:"APDU 送信", apdu_ready:"待機中。",
    k_spec:"SGP.22 仕様", k_iccid:"有効 ICCID", k_ims_dom:"IMS ドメイン", k_wifi_ip:"Wi-Fi IP", k_heap:"空きヒープ",
    k_swu:"SWu 状態", k_epdg_fqdn:"ePDG FQDN", k_epdg_ip:"ePDG IP", k_inner_ip:"内部 IP", k_pcscf:"P-CSCF IP",
    k_ims:"IMS 登録", k_msisdn:"SIM 番号", k_txrx:"送信 / 受信", k_err:"最新エラー"
  },
  es: {
    nav_sim:"SIM", nav_profiles:"Perfiles", nav_status:"Estado", nav_calls:"Llamadas", nav_sms:"SMS", nav_tg:"Bot Telegram", nav_carriers:"Operadores", nav_log:"Registro", nav_apdu:"Consola APDU",
    loading:"Cargando...", no_sms:"No hay SMS guardados.", no_profiles:"No se encontraron perfiles.", unnamed:"(Sin nombre)",
    enabled_badge:"ACTIVO", disabled_badge:"INACTIVO", btn_enable:"Activar", btn_disable:"Desactivar",
    confirm_disable_prof:"¿Desactivar el perfil activo?", confirm_enable_prof:"¿Activar este perfil (reinicia la tarjeta)?",
    sip_imei_label:"IMEI SIP del dispositivo", ph_imei:"15 dígitos", btn_save_imei:"Guardar IMEI",
    imei_read_err:"No se pudo leer el IMEI SIP.", imei_save_err:"No se pudo guardar el IMEI SIP.",
    sim_status:"Estado eUICC y SIM activa", btn_reset:"Reiniciar USIM", btn_refresh:"Actualizar", profiles_title:"Perfiles instalados",
    th_profile:"Perfil / Operador", th_iccid:"ICCID", th_state:"Estado", th_actions:"Acciones",
    connection_title:"Estado VoWiFi", connection_error:"No se pudo leer el estado VoWiFi.",
    clear_log:"Borrar registro", clear_log_confirm:"¿Borrar todo el registro?", clear_log_error:"No se pudo borrar el registro.",
    log_full:"Registro lleno (32 KiB). Bórralo para continuar.", log_error:"No se pudo cargar el registro.",
    sms_title:"VoWiFi / SMS over IP", btn_start_vw:"Iniciar VoWiFi", btn_stop:"Detener", log_title:"Registro Consola (SWu / IMS / SIP)",
    ph_epdg:"FQDN ePDG personalizado (opcional)", ph_sms_text:"Texto SMS (GSM-7 / UCS-2 / Emoji)", btn_send_sms:"Enviar SMS",
    sms_archive:"Archivo SMS (LittleFS)", btn_csv:"CSV", btn_excel:"Excel", btn_clear:"Borrar todo",
    th_type:"Tipo", th_contact:"Contacto", th_time:"Hora", th_message:"Mensaje", th_delete:"Eliminar", th_number:"Número",
    calls_title:"Llamadas VoWiFi", btn_dial:"Llamar", btn_hangup:"Colgar",
    ph_call_to:"Número o código USSD", btn_ussd:"Enviar USSD", ph_ussd_reply:"Respuesta USSD", btn_reply:"Responder", no_calls:"No hay llamadas registradas.",
    vm_title:"Buzón VoWiFi", vm_on:"Activo", vm_max:"Máx (s)", vm_auto_hangup:"Colgar auto (s)", vm_manual:"0s (manual)",
    ph_vm_greet:"Texto saludo (vista previa TTS)", btn_vm_tts:"Vista TTS", btn_vm_upload:"Subir audio", btn_vm_default:"Tono por defecto",
    th_sender:"Remitente", th_date:"Fecha", th_duration:"Duración", vm_empty:"No hay mensajes de voz.", btn_play:"Escuchar", btn_download:"Descargar",
    tg_title:"Enrutamiento Bot Telegram (API / QR)", tg_on:"Activo", tg_pair:"Vincular QR", tg_test:"Test", btn_save:"Guardar",
    ph_tg_token:"Token Bot (123456:ABC...)", ph_tg_chat:"Chat ID (auto por QR)",
    carriers_title:"Perfiles de operador (LittleFS)", btn_reload:"Recargar", btn_save_prof:"Guardar perfil", btn_new_clear:"Nuevo / Limpiar",
    ca_title:"Certificado CA ePDG (opcional, DER/PEM)", btn_upload_ca:"Subir CA (.crt/.pem/.der)", ca_empty:"Sin CA personalizada.",
    ph_cp_name:"Nombre", ph_cp_apn:"APN (ims)", th_plmn:"PLMN", th_name:"Nombre", th_apn_port:"APN / Puerto", th_flags:"Banderas",
    apdu_title:"Consola APDU (ISO 7816-3 T=0)", btn_send_apdu:"Enviar APDU", apdu_ready:"Listo.",
    k_spec:"Spec SGP.22", k_iccid:"ICCID activo", k_ims_dom:"Dominio IMS", k_wifi_ip:"IP Wi-Fi", k_heap:"Heap libre",
    k_swu:"Estado SWu", k_epdg_fqdn:"FQDN ePDG", k_epdg_ip:"IP ePDG", k_inner_ip:"IP Interna", k_pcscf:"IP P-CSCF",
    k_ims:"Reg. IMS", k_msisdn:"Número SIM", k_txrx:"TX / RX", k_err:"Último error"
  }
};
function t(k) {
  const lang = localStorage.getItem('lang') || 'it';
  return (I18N[lang] && I18N[lang][k]) || (I18N.en && I18N.en[k]) || k;
}
function setLang(lang) {
  if (!I18N[lang]) lang = 'it';
  localStorage.setItem('lang', lang);
  document.getElementById('langSel').value = lang;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.getAttribute('data-i18n');
    el.textContent = t(k);
  });
  document.querySelectorAll('[data-i18n-ph]').forEach(el => {
    const k = el.getAttribute('data-i18n-ph');
    if (I18N[lang][k]) el.placeholder = I18N[lang][k];
  });
  if (typeof loadStatus === 'function') loadStatus();
  if (typeof loadSms === 'function') loadSms();
  if (document.getElementById('page-vowifi').classList.contains('active')) loadConnection();
}
async function loadTg() {
  const r = await fetch('/api/telegram');
  const d = await r.json();
  document.getElementById('tgEnabled').checked = !!d.enabled;
  document.getElementById('tgChatId').value = d.chatId || '';
  const b = document.getElementById('tgBadge');
  b.textContent = d.enabled ? (d.chatId ? 'PAIRED' : 'WAIT QR') : 'OFF';
  b.className = 'badge ' + (d.enabled && d.chatId ? 'on' : 'off');
  document.getElementById('tgErr').textContent = d.lastError || '';
  if (d.pairUrl) showTgQr(d.pairUrl, d.pairCode);
}
function showTgQr(url, code) {
  const box = document.getElementById('tgPairBox');
  box.style.display = 'flex';
  document.getElementById('tgQrImg').src = 'https://api.qrserver.com/v1/create-qr-code/?size=160x160&data=' + encodeURIComponent(url);
  document.getElementById('tgPairCode').textContent = 'Code: /start ' + (code || '');
  const a = document.getElementById('tgPairLink');
  a.href = url; a.textContent = url;
}
async function saveTg() {
  const r = await fetch('/api/telegram/save', { method:'POST', body:new URLSearchParams({
    enabled: document.getElementById('tgEnabled').checked ? '1' : '0',
    botToken: document.getElementById('tgToken').value.trim(),
    chatId: document.getElementById('tgChatId').value.trim()
  })});
  const d = await r.json();
  toast(d.ok ? 'Telegram salvato' : (d.error || 'Errore'), !d.ok);
  document.getElementById('tgToken').value = '';
  await loadTg();
}
async function pairTg() {
  const r = await fetch('/api/telegram/pair', { method:'POST' });
  const d = await r.json();
  if (d.ok && d.pairUrl) { showTgQr(d.pairUrl, d.pairCode); toast('Scansiona QR con Telegram'); }
  else toast(d.error || 'Errore pairing', true);
  await loadTg();
}
async function testTg() {
  const r = await fetch('/api/telegram/test', { method:'POST' });
  const d = await r.json();
  toast(d.ok ? 'Messaggio Telegram inviato' : (d.error || 'Errore'), !d.ok);
  await loadTg();
}
async function refreshAll() {
  await Promise.allSettled([loadStatus(), loadSms(), loadCalls(), loadVm(), loadCarriers(), loadCaCerts(), loadTg()]);
}
setLang(localStorage.getItem('lang') || 'it');
showPage(localStorage.getItem('activePanel') || 'status');
refreshAll();
setInterval(() => {
  const page = document.querySelector('.page-view.active')?.id;
  if (page === 'page-sms') loadSms();
  if (page === 'page-calls') { loadCalls(); loadVm(); }
  if (page === 'page-carriers') loadCaCerts();
  if (page === 'page-vowifi') loadConnection();
  if (page === 'page-logs') loadConnectionLog();
}, 3000);
</script>
</body>
</html>)HTML";

int hexNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

} // namespace

WebUiServer::WebUiServer(SimIso7816 &sim, EuiccLpa &lpa, SimIdentity &id, EuiccInfo &euicc,
                         SwuIkeClient &swu, ImsSipClient &ims, SmsStore &smsStore,
                         CarrierProfileManager &carriers)
    : _sim(sim), _lpa(lpa), _id(id), _euicc(euicc),
      _swu(swu), _ims(ims), _smsStore(smsStore), _carriers(carriers) {}

String WebUiServer::jsonEscape(const char *s) {
    if (!s) return "";
    String out;
    out.reserve(strlen(s) + 8);
    for (size_t i = 0; s[i] != '\0'; ++i) {
        char c = s[i];
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (static_cast<uint8_t>(c) >= 0x20) {
            out += c;
        }
    }
    return out;
}

size_t WebUiServer::parseHex(const String &s, uint8_t *out, size_t maxLen) {
    size_t n = 0;
    size_t i = 0;
    while (i < s.length() && n < maxLen) {
        while (i < s.length() && (s[i] == ' ' || s[i] == '\t' || s[i] == ':' || s[i] == '-')) i++;
        if (i + 1 >= s.length()) break;
        int hi = hexNibble(s[i++]);
        int lo = hexNibble(s[i++]);
        if (hi < 0 || lo < 0) break;
        out[n++] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return n;
}

extern bool appDialCall(const char *to);
extern bool appHangupCall();
extern bool appSendDtmf(char digit);
extern void appScheduleReboot(uint32_t delayMs);
extern String appGetCallsJson();
extern bool appSetVowifi(bool enable, const char *epdg, uint16_t port);
extern bool appSendUssd(const String &value, bool reply);
extern const char *appUssdState();
extern const String &appUssdText();

void WebUiServer::begin(uint16_t port) {
    _ims.loadSipImei();
    _server.on("/api/ims/imei", HTTP_GET, [this]() {
        _server.sendHeader("Cache-Control", "no-store");
        _server.send(200, "application/json", String("{\"imei\":\"") + _ims.sipImei() + "\"}");
    });
    _server.on("/api/ims/imei", HTTP_POST, [this]() {
        const String imei = _server.arg("imei");
        if (!_server.hasArg("imei") ||
            (imei.length() && (imei.length() != 15 || strspn(imei.c_str(), "0123456789") != 15))) {
            _server.send(400, "application/json", "{\"ok\":false,\"error\":\"Inserisci 15 cifre o lascia il campo vuoto.\"}");
        } else if (!_ims.saveSipImei(imei.c_str())) {
            _server.send(500, "application/json", "{\"ok\":false,\"error\":\"Salvataggio nella memoria del dispositivo non riuscito.\"}");
        } else {
            _server.send(200, "application/json", "{\"ok\":true}");
        }
    });
    _server.on("/", HTTP_GET, [this]() { handleRoot(); });
    _server.on("/api/status", HTTP_GET, [this]() { handleApiStatus(); });
    _server.on("/api/profiles", HTTP_GET, [this]() { handleApiProfiles(); });
    _server.on("/api/profiles/enable", HTTP_POST, [this]() { handleApiEnable(); });
    _server.on("/api/profiles/disable", HTTP_POST, [this]() { handleApiDisable(); });
    _server.on("/api/profiles/nickname", HTTP_POST, [this]() { handleApiNickname(); });
    _server.on("/api/profiles/delete", HTTP_POST, [this]() { handleApiDelete(); });
    _server.on("/api/sim/reset", HTTP_POST, [this]() { handleApiReset(); });
    _server.on("/api/apdu", HTTP_POST, [this]() { handleApiApdu(); });
    _server.on("/api/sms", HTTP_GET, [this]() { handleApiSms(); });
    _server.on("/api/vowifi/status", HTTP_GET, [this]() { handleApiSms(true); });
    _server.on("/api/log", HTTP_GET, [this]() {
        const char *history = _swu.diagHistory();
        _server.sendHeader("Cache-Control", "no-store");
        _server.sendHeader("X-Log-Full", _swu.diagHistoryFull() ? "1" : "0");
        _server.setContentLength(strlen(history));
        _server.send(200, "text/plain; charset=utf-8", "");
        _server.sendContent(history, strlen(history));
    });
    _server.on("/api/system/reboot", HTTP_POST, [this]() {
        appScheduleReboot(600);
        _server.send(200, "application/json", "{\"ok\":true,\"rebooting\":true}");
    });
    _server.on("/api/log/clear", HTTP_POST, [this]() {
        _swu.clearDiagHistory();
        _server.send(200, "application/json", "{\"ok\":true}");
    });
    _server.on("/api/vowifi/start", HTTP_POST, [this]() { handleApiVowifiStart(); });
    _server.on("/api/vowifi/stop", HTTP_POST, [this]() { handleApiVowifiStop(); });
    _server.on("/api/sms/send", HTTP_POST, [this]() { handleApiSmsSend(); });
    _server.on("/api/sms/delete", HTTP_POST, [this]() { handleApiSmsDelete(); });
    _server.on("/api/sms/clear", HTTP_POST, [this]() { handleApiSmsClear(); });
    _server.on("/api/sms/export", HTTP_GET, [this]() {
        String fmt = _server.arg("fmt");
        fmt.toLowerCase();
        if (fmt == "xls" || fmt == "excel") {
            String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
                         "<?mso-application progid=\"Excel.Sheet\"?>\r\n"
                         "<Workbook xmlns=\"urn:schemas-microsoft-com:office:spreadsheet\" "
                         "xmlns:ss=\"urn:schemas-microsoft-com:office:spreadsheet\">\r\n"
                         "<Worksheet ss:Name=\"SMS\"><Table>\r\n"
                         "<Row><Cell><Data ss:Type=\"String\">ID</Data></Cell>"
                         "<Cell><Data ss:Type=\"String\">Direction</Data></Cell>"
                         "<Cell><Data ss:Type=\"String\">Delivered</Data></Cell>"
                         "<Cell><Data ss:Type=\"String\">Peer</Data></Cell>"
                         "<Cell><Data ss:Type=\"String\">Timestamp</Data></Cell>"
                         "<Cell><Data ss:Type=\"String\">Text</Data></Cell></Row>\r\n";
            for (size_t i = 0; i < _smsStore.count(); ++i) {
                const auto &m = _smsStore.at(i);
                String t = String(m.text);
                t.replace("&", "&amp;"); t.replace("<", "&lt;"); t.replace(">", "&gt;");
                String p = String(m.peer);
                p.replace("&", "&amp;"); p.replace("<", "&lt;"); p.replace(">", "&gt;");
                xml += "<Row><Cell><Data ss:Type=\"Number\">" + String(m.id) + "</Data></Cell>"
                       "<Cell><Data ss:Type=\"String\">" + (m.outgoing ? "TX" : "RX") + "</Data></Cell>"
                       "<Cell><Data ss:Type=\"String\">" + (m.delivered ? "yes" : "no") + "</Data></Cell>"
                       "<Cell><Data ss:Type=\"String\">" + p + "</Data></Cell>"
                       "<Cell><Data ss:Type=\"String\">" + String(m.timestamp) + "</Data></Cell>"
                       "<Cell><Data ss:Type=\"String\">" + t + "</Data></Cell></Row>\r\n";
            }
            xml += "</Table></Worksheet></Workbook>\r\n";
            _server.sendHeader("Content-Disposition", "attachment; filename=\"sms_export.xls\"");
            _server.send(200, "application/vnd.ms-excel; charset=utf-8", xml);
        } else {
            String csv = "\xEF\xBB\xBFid,direction,delivered,peer,timestamp,text\r\n";
            for (size_t i = 0; i < _smsStore.count(); ++i) {
                const auto &m = _smsStore.at(i);
                String t = String(m.text);
                t.replace("\"", "\"\"");
                csv += String(m.id) + "," + (m.outgoing ? "TX" : "RX") + "," +
                       (m.delivered ? "yes" : "no") + ",\"" + String(m.peer) + "\",\"" +
                       String(m.timestamp) + "\",\"" + t + "\"\r\n";
            }
            _server.sendHeader("Content-Disposition", "attachment; filename=\"sms_export.csv\"");
            _server.send(200, "text/csv; charset=utf-8", csv);
        }
    });
    _server.on("/api/telegram", HTTP_GET, [this]() {
        _server.send(200, "application/json", appTelegram().statusJson());
    });
    _server.on("/api/telegram/save", HTTP_POST, [this]() {
        bool en = (_server.arg("enabled") == "1" || _server.arg("enabled") == "true");
        bool ok = appTelegram().saveConfig(en, _server.arg("botToken").c_str(), _server.arg("chatId").c_str());
        _server.send(ok ? 200 : 500, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Save failed\"}");
    });
    _server.on("/api/telegram/pair", HTTP_POST, [this]() {
        String url, err;
        bool ok = appTelegram().startPairing(url, err);
        String json = String("{\"ok\":") + (ok ? "true" : "false") +
                      ",\"pairCode\":\"" + jsonEscape(appTelegram().pairCode()) + "\"" +
                      ",\"pairUrl\":\"" + jsonEscape(url.c_str()) + "\"" +
                      ",\"error\":\"" + jsonEscape(err.c_str()) + "\"}";
        _server.send(ok ? 200 : 400, "application/json", json);
    });
    _server.on("/api/telegram/test", HTTP_POST, [this]() {
        String err;
        bool ok = appTelegram().sendTestMessage(err);
        String json = String("{\"ok\":") + (ok ? "true" : "false") +
                      ",\"error\":\"" + jsonEscape(err.c_str()) + "\"}";
        _server.send(ok ? 200 : 400, "application/json", json);
    });
    _server.on("/api/carriers", HTTP_GET, [this]() { handleApiCarriers(); });
    _server.on("/api/carriers/save", HTTP_POST, [this]() { handleApiCarriersSave(); });
    _server.on("/api/carriers/delete", HTTP_POST, [this]() { handleApiCarriersDelete(); });
    _server.on("/api/carriers/ca", HTTP_GET, [this]() {
        String out = "{\"certs\":[";
        bool first = true;
        if (LittleFS.exists("/certs")) {
            File dir = LittleFS.open("/certs");
            if (dir && dir.isDirectory()) {
                File f = dir.openNextFile();
                while (f) {
                    String name = String(f.name());
                    int slash = name.lastIndexOf('/');
                    if (slash >= 0) name = name.substring(slash + 1);
                    if (name.endsWith(".der")) {
                        String stem = name.substring(0, name.length() - 4);
                        int dash = stem.indexOf('-');
                        if (dash > 0) {
                            String mcc = stem.substring(0, dash);
                            String mnc = stem.substring(dash + 1);
                            if (!first) out += ",";
                            first = false;
                            out += "{\"mcc\":\"" + jsonEscape(mcc.c_str()) +
                                   "\",\"mnc\":\"" + jsonEscape(mnc.c_str()) +
                                   "\",\"bytes\":" + String(static_cast<unsigned long>(f.size())) + "}";
                        }
                    }
                    f.close();
                    f = dir.openNextFile();
                }
            }
            if (dir) dir.close();
        }
        out += "]}";
        _server.send(200, "application/json", out);
    });
    _server.on("/api/carriers/ca", HTTP_DELETE, [this]() {
        String mcc = _server.arg("mcc"); mcc.trim();
        String mnc = _server.arg("mnc"); mnc.trim();
        if (mnc.length() == 1) mnc = "0" + mnc;
        String path = "/certs/" + mcc + "-" + mnc + ".der";
        bool ok = (mcc.length() == 3 && (mnc.length() == 2 || mnc.length() == 3) && LittleFS.exists(path))
            ? LittleFS.remove(path) : false;
        _server.send(ok ? 200 : 404, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
    });
    _server.on("/api/carriers/ca", HTTP_POST,
        [this]() {
            bool ok = false;
            String err = "Certificato non valido (max 4096 B DER/PEM)";
            String mcc = _server.arg("mcc"); mcc.trim();
            String mnc = _server.arg("mnc"); mnc.trim();
            if (mnc.length() == 1) mnc = "0" + mnc;
            if (mcc.length() != 3 || (mnc.length() != 2 && mnc.length() != 3)) {
                err = "MCC (3 cifre) o MNC (2-3 cifre) non valido";
            } else if (g_caUpLen > 32 && g_caUpLen < 4096) {
                mbedtls_x509_crt crt;
                mbedtls_x509_crt_init(&crt);
                int rc = -1;
                if (g_caUpBuf[0] == 0x30) {
                    rc = mbedtls_x509_crt_parse_der(&crt, g_caUpBuf, g_caUpLen);
                } else {
                    g_caUpBuf[g_caUpLen] = '\0';
                    rc = mbedtls_x509_crt_parse(&crt, g_caUpBuf, g_caUpLen + 1);
                }
                mbedtls_x509_crt_free(&crt);
                if (rc == 0) {
                    if (!LittleFS.exists("/certs")) LittleFS.mkdir("/certs");
                    String path = "/certs/" + mcc + "-" + mnc + ".der";
                    File f = LittleFS.open(path, "w");
                    if (f) {
                        size_t w = f.write(g_caUpBuf, g_caUpLen);
                        f.close();
                        ok = (w == g_caUpLen);
                    } else {
                        err = "Errore scrittura LittleFS";
                    }
                } else {
                    err = "Parsing X.509 fallito";
                }
            }
            g_caUpLen = 0;
            String json = String("{\"ok\":") + (ok ? "true" : "false") +
                          (ok ? "}" : (",\"error\":\"" + jsonEscape(err.c_str()) + "\"}"));
            _server.send(ok ? 200 : 400, "application/json", json);
        },
        [this]() {
            HTTPUpload &up = _server.upload();
            if (up.status == UPLOAD_FILE_START) {
                g_caUpLen = 0;
            } else if (up.status == UPLOAD_FILE_WRITE) {
                if (g_caUpLen + up.currentSize < 4096) {
                    memcpy(g_caUpBuf + g_caUpLen, up.buf, up.currentSize);
                    g_caUpLen += up.currentSize;
                } else {
                    g_caUpLen = 0;
                }
            }
        });
    _server.on("/api/calls", HTTP_GET, [this]() {
        String json = appGetCallsJson();
        json.remove(json.length() - 1);
        json += String(",\"ussd\":{\"state\":\"") + appUssdState() +
                "\",\"text\":\"" + jsonEscape(appUssdText().c_str()) + "\"}}";
        _server.send(200, "application/json", json);
    });
    _server.on("/api/ussd", HTTP_POST, [this]() {
        const bool ok = appSendUssd(_server.arg("value"), _server.arg("reply") == "1");
        const String json = String("{\"ok\":") + (ok ? "true" : "false") +
                            ",\"ussd\":{\"state\":\"" + appUssdState() +
                            "\",\"text\":\"" + jsonEscape(appUssdText().c_str()) + "\"}" +
                            (ok ? "}" : ",\"error\":\"Verifica la connessione IMS e lo stato della sessione USSD.\"}");
        _server.send(ok ? 200 : 409, "application/json", json);
    });
    _server.on("/api/calls/dial", HTTP_POST, [this]() {
        String to = _server.arg("to");
        to.trim();
        if (to.length() == 0) {
            _server.send(400, "application/json", "{\"ok\":false,\"error\":\"Missing number\"}");
            return;
        }
        bool ok = appDialCall(to.c_str());
        _server.send(ok ? 200 : 409, "application/json",
                     ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"IMS not registered or tunnel down\"}");
    });
    _server.on("/api/calls/hangup", HTTP_POST, [this]() {
        bool ok = appHangupCall();
        _server.send(200, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":true,\"note\":\"No active call\"}");
    });
    _server.on("/api/calls/dtmf", HTTP_POST, [this]() {
        String d = _server.arg("digit");
        if (d.length() != 1) {
            _server.send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid digit\"}");
            return;
        }
        bool ok = appSendDtmf(d[0]);
        _server.send(ok ? 200 : 409, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"No active call\"}");
    });
    _server.on("/api/vm", HTTP_GET, [this]() {
        _server.send(200, "application/json", appVoicemail().toJson());
    });
    _server.on("/api/vm/config", HTTP_POST, [this]() {
        bool en = (_server.arg("enabled") == "1" || _server.arg("enabled") == "true");
        uint16_t maxSec = static_cast<uint16_t>(_server.arg("maxSec").toInt());
        uint16_t autoHangup = _server.hasArg("autoHangupSec")
            ? static_cast<uint16_t>(_server.arg("autoHangupSec").toInt())
            : appVoicemail().config().autoHangupSec;
        appVoicemail().saveConfig(en, maxSec ? maxSec : 30, autoHangup, _server.arg("greetingText").c_str());
        _server.send(200, "application/json", "{\"ok\":true}");
    });
    _server.on("/api/vm/greeting", HTTP_POST,
        [this]() {
            bool ok = appVoicemail().endGreetingUpload();
            _server.send(ok ? 200 : 400, "application/json",
                         ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Audio troppo corto o grande (max 20s)\"}");
        },
        [this]() {
            HTTPUpload &up = _server.upload();
            if (up.status == UPLOAD_FILE_START) {
                appVoicemail().beginGreetingUpload();
            } else if (up.status == UPLOAD_FILE_WRITE) {
                appVoicemail().writeGreetingChunk(up.buf, up.currentSize);
            }
        });
    _server.on("/api/vm/greeting", HTTP_DELETE, [this]() {
        appVoicemail().clearCustomGreeting();
        _server.send(200, "application/json", "{\"ok\":true}");
    });
    _server.on("/api/vm/play", HTTP_GET, [this]() {
        uint32_t id = static_cast<uint32_t>(strtoul(_server.arg("id").c_str(), nullptr, 10));
        const VmRecord *rec = appVoicemail().findById(id);
        if (!rec) { _server.send(404, "text/plain", "Not found"); return; }
        char path[48];
        VoicemailManager::recordPath(id, path, sizeof(path));
        File f = LittleFS.open(path, "r");
        if (!f) { _server.send(404, "text/plain", "File missing"); return; }
        size_t samples = f.size();
        uint8_t hdr[44];
        VoicemailManager::buildWavHeader(static_cast<uint32_t>(samples), hdr);
        if (_server.arg("dl") == "1") {
            _server.sendHeader("Content-Disposition",
                               String("attachment; filename=\"vm_") + String(id) + ".wav\"");
        }
        _server.setContentLength(44 + samples * 2U);
        _server.send(200, "audio/wav", "");
        WiFiClient client = _server.client();
        client.write(hdr, 44);
        uint8_t inBuf[256];
        int16_t outBuf[256];
        while (f.available() && client.connected()) {
            size_t r = f.read(inBuf, sizeof(inBuf));
            if (r == 0) break;
            for (size_t i = 0; i < r; ++i) {
                outBuf[i] = (rec->pt == 8) ? VoicemailManager::alawToPcm(inBuf[i])
                                           : VoicemailManager::ulawToPcm(inBuf[i]);
            }
            client.write(reinterpret_cast<const uint8_t *>(outBuf), r * 2U);
        }
        f.close();
    });
    _server.on("/api/vm/delete", HTTP_POST, [this]() {
        uint32_t id = static_cast<uint32_t>(strtoul(_server.arg("id").c_str(), nullptr, 10));
        bool ok = appVoicemail().deleteById(id);
        _server.send(ok ? 200 : 404, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
    });
    _server.begin(port);
    Serial.printf("[WEB] HTTP server started on port %u\n", port);
}

void WebUiServer::handleClient() {
    _server.handleClient();
}

void WebUiServer::handleRoot() {
    _server.send_P(200, "text/html; charset=utf-8", kIndexHtml);
}

void WebUiServer::handleApiStatus() {
    String atrHex;
    for (size_t i = 0; i < _id.atrLen; ++i) {
        char tmp[4];
        snprintf(tmp, sizeof(tmp), "%02X%s", _id.atr[i], (i + 1 < _id.atrLen) ? " " : "");
        atrHex += tmp;
    }

    String ipStr = (WiFi.status() == WL_CONNECTED)
                       ? WiFi.localIP().toString()
                       : WiFi.softAPIP().toString();

    String json = "{";
    json += "\"eid\":\"" + jsonEscape(_euicc.eid) + "\",";
    json += "\"specVersion\":\"" + jsonEscape(_euicc.specVersion) + "\",";
    json += "\"atr\":\"" + atrHex + "\",";
    json += "\"iccid\":\"" + jsonEscape(_id.iccid) + "\",";
    json += "\"imsi\":\"" + jsonEscape(_id.imsi) + "\",";
    json += "\"mcc\":\"" + jsonEscape(_id.mcc) + "\",";
    json += "\"mnc\":\"" + jsonEscape(_id.mnc) + "\",";
    json += "\"smsc\":\"" + jsonEscape(_ims.effectiveSmsc(_id)) + "\",";
    json += "\"epdgFqdn\":\"" + jsonEscape(_id.epdgFqdn) + "\",";
    json += "\"imsDomain\":\"" + jsonEscape(_id.imsDomain) + "\",";
    json += "\"ip\":\"" + ipStr + "\",";
    json += "\"freeHeap\":" + String(ESP.getFreeHeap());
    json += "}";
    _server.send(200, "application/json", json);
}

void WebUiServer::handleApiProfiles() {
    _lpa.refresh(_euicc);

    String json = "{\"ok\":";
    json += _euicc.isdROk ? "true" : "false";
    json += ",\"eid\":\"" + jsonEscape(_euicc.eid) + "\"";
    json += ",\"specVersion\":\"" + jsonEscape(_euicc.specVersion) + "\"";
    json += ",\"error\":\"" + jsonEscape(_euicc.lastError) + "\"";
    json += ",\"profiles\":[";
    for (size_t i = 0; i < _euicc.profileCount; ++i) {
        const EuiccProfile &p = _euicc.profiles[i];
        if (i > 0) json += ",";
        json += "{";
        json += "\"iccid\":\"" + jsonEscape(p.iccid) + "\",";
        json += "\"aid\":\"" + jsonEscape(p.isdpAid) + "\",";
        json += "\"enabled\":" + String(p.enabled ? "true" : "false") + ",";
        json += "\"class\":" + String(p.profileClass) + ",";
        json += "\"nickname\":\"" + jsonEscape(p.nickname) + "\",";
        json += "\"provider\":\"" + jsonEscape(p.provider) + "\",";
        json += "\"name\":\"" + jsonEscape(p.name) + "\"";
        json += "}";
    }
    json += "]}";
    _server.send(200, "application/json", json);
}

void WebUiServer::handleApiEnable() {
    String iccid = _server.arg("iccid");
    uint8_t rc = 0xFF;
    char err[96] = {0};
    bool ok = _lpa.enableProfile(iccid.c_str(), rc, err, sizeof(err));
    if (ok) {
        // Cold reset card so the newly enabled profile takes effect.
        _sim.loadIdentity(_id);
    }
    String json = "{\"ok\":" + String(ok ? "true" : "false") +
                  ",\"resultCode\":" + String(rc) +
                  ",\"message\":\"Profile enabled & card reset\"" +
                  ",\"error\":\"" + jsonEscape(err) + "\"}";
    _server.send(ok ? 200 : 400, "application/json", json);
}

void WebUiServer::handleApiDisable() {
    String iccid = _server.arg("iccid");
    uint8_t rc = 0xFF;
    char err[96] = {0};
    bool ok = _lpa.disableProfile(iccid.c_str(), rc, err, sizeof(err));
    if (ok) {
        _sim.resetAndReadAtr(_id);
        _sim.readIccid(_id);
    }
    String json = "{\"ok\":" + String(ok ? "true" : "false") +
                  ",\"resultCode\":" + String(rc) +
                  ",\"message\":\"Profile disabled\"" +
                  ",\"error\":\"" + jsonEscape(err) + "\"}";
    _server.send(ok ? 200 : 400, "application/json", json);
}

void WebUiServer::handleApiNickname() {
    String iccid = _server.arg("iccid");
    String name = _server.arg("name");
    uint8_t rc = 0xFF;
    char err[96] = {0};
    bool ok = _lpa.setNickname(iccid.c_str(), name.c_str(), rc, err, sizeof(err));
    String json = "{\"ok\":" + String(ok ? "true" : "false") +
                  ",\"resultCode\":" + String(rc) +
                  ",\"message\":\"Nickname updated\"" +
                  ",\"error\":\"" + jsonEscape(err) + "\"}";
    _server.send(ok ? 200 : 400, "application/json", json);
}

void WebUiServer::handleApiDelete() {
    String iccid = _server.arg("iccid");
    uint8_t rc = 0xFF;
    char err[96] = {0};
    bool ok = _lpa.deleteProfile(iccid.c_str(), rc, err, sizeof(err));
    String json = "{\"ok\":" + String(ok ? "true" : "false") +
                  ",\"resultCode\":" + String(rc) +
                  ",\"message\":\"Profile deleted\"" +
                  ",\"error\":\"" + jsonEscape(err) + "\"}";
    _server.send(ok ? 200 : 400, "application/json", json);
}

void WebUiServer::handleApiReset() {
    bool ok = _sim.loadIdentity(_id);
    String json = "{\"ok\":" + String(ok ? "true" : "false") +
                  ",\"iccid\":\"" + jsonEscape(_id.iccid) + "\"" +
                  ",\"imsi\":\"" + jsonEscape(_id.imsi) + "\"" +
                  ",\"error\":\"" + String(ok ? "" : "ATR ok or failed, USIM not readable") + "\"}";
    _server.send(200, "application/json", json);
}

void WebUiServer::handleApiApdu() {
    String hex = _server.arg("hex");
    uint8_t cmd[240];
    size_t cmdLen = parseHex(hex, cmd, sizeof(cmd));
    if (cmdLen < 4) {
        _server.send(400, "application/json", "{\"ok\":false,\"error\":\"Need at least 4 hex bytes\"}");
        return;
    }

    uint8_t resp[512];
    size_t respLen = 0;
    uint16_t sw = 0;
    bool ok = _sim.transceiveApdu(cmd, cmdLen, resp, sizeof(resp), respLen, sw);

    String dataHex;
    for (size_t i = 0; i < respLen; ++i) {
        char tmp[4];
        snprintf(tmp, sizeof(tmp), "%02X%s", resp[i], (i + 1 < respLen) ? " " : "");
        dataHex += tmp;
    }
    char swHex[8];
    snprintf(swHex, sizeof(swHex), "%04X", sw);

    String json = "{\"ok\":" + String(ok ? "true" : "false") +
                  ",\"sw\":\"" + String(swHex) + "\"" +
                  ",\"len\":" + String(respLen) +
                  ",\"data\":\"" + dataHex + "\"}";
    _server.send(200, "application/json", json);
}

void WebUiServer::handleApiSms(bool statusOnly) {
    const bool archiveOnly = !statusOnly && _server.arg("view") == "archive";
    String json = "{";
    if (!archiveOnly) {
        json += String("\"enabled\":") + (_swu.wantsAutoReconnect() ? "true," : "false,");
        json += "\"swuState\":\"" + String(_swu.stateName()) + "\",";
        json += "\"epdgFqdn\":\"" + jsonEscape(_swu.epdgFqdn()[0] ? _swu.epdgFqdn() : _id.epdgFqdn) + "\",";
        json += "\"epdgIp\":\"" + _swu.epdgIp().toString() + "\",";
        json += "\"innerIp\":\"" + _swu.innerIp().toString() + "\",";
        json += "\"pcscfIp\":\"" + _swu.pcscfIp().toString() + "\",";
        json += "\"imsRegistered\":" + String(_ims.isRegistered() ? "true" : "false") + ",";
        json += "\"msisdn\":\"" + jsonEscape(_ims.msisdn()) + "\",";
        json += "\"txCount\":" + String(_swu.txCount()) + ",";
        json += "\"rxCount\":" + String(_swu.rxCount()) + ",";
        json += "\"lastError\":\"" + jsonEscape(_swu.lastError()) + "\"";
        if (statusOnly) {
            _server.send(200, "application/json", json + "}");
            return;
        }
        json += ",\"diagInfo\":\"" + jsonEscape(_swu.diagInfo()) + "\",";
    }
    json += "\"storageMounted\":" + String(_smsStore.isMounted() ? "true" : "false") + ",";
    json += "\"storedCount\":" + String(_smsStore.count()) + ",";
    json += "\"messages\":[";
    for (size_t i = 0; i < _smsStore.count(); ++i) {
        const SmsRecord &r = _smsStore.at(i);
        if (i > 0) json += ",";
        json += "{\"id\":" + String(r.id) +
                ",\"outgoing\":" + String(r.outgoing ? "true" : "false") +
                ",\"delivered\":" + String(r.delivered ? "true" : "false") +
                ",\"peer\":\"" + jsonEscape(r.peer) +
                "\",\"timestamp\":\"" + jsonEscape(r.timestamp) +
                "\",\"text\":\"" + jsonEscape(r.text) + "\"}";
    }
    json += "]}";
    _server.send(200, "application/json", json);
}

void WebUiServer::handleApiVowifiStart() {
    String epdg = _server.arg("epdg");
    uint16_t port = static_cast<uint16_t>(_server.arg("port").toInt());
    epdg.trim();
    if (epdg.length() > 79 || strspn(epdg.c_str(), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != epdg.length()) {
        _server.send(400, "application/json", "{\"ok\":false,\"error\":\"Nome ePDG non valido.\"}");
        return;
    }
    bool ok = appSetVowifi(true, epdg.c_str(), port);
    const CarrierProfile prof = _carriers.resolve(_id.mcc, _id.mnc);
    String json = "{\"ok\":" + String(ok ? "true" : "false") +
                  ",\"enabled\":true" +
                  ",\"state\":\"" + String(_swu.stateName()) + "\"" +
                  ",\"profile\":\"" + jsonEscape(prof.name) + "\"" +
                  ",\"epdgIp\":\"" + _swu.epdgIp().toString() + "\"" +
                  ",\"error\":\"" + jsonEscape(_swu.lastError()) + "\"}";
    _server.send(ok ? 200 : 400, "application/json", json);
}

void WebUiServer::handleApiVowifiStop() {
    appSetVowifi(false, nullptr, 0);
    _server.send(200, "application/json", "{\"ok\":true,\"state\":\"IDLE\"}");
}

void WebUiServer::handleApiSmsSend() {
    String to = _server.arg("to");
    String text = _server.arg("text");
    String smscArg = _server.arg("smsc");
    smscArg.trim();
    const char *smsc = smscArg.length() ? smscArg.c_str() : _ims.effectiveSmsc(_id);
    if (to.length() == 0 || text.length() == 0) {
        _server.send(400, "application/json", "{\"ok\":false,\"error\":\"Missing to or text\"}");
        return;
    }

    uint8_t rpdu[240];
    size_t rpLen = 0;
    bool ok = SmsTpdu::encodeRpDataMo(_rpMsgRef++, _tpMsgRef++,
                                      smsc, to.c_str(), text.c_str(),
                                      rpdu, sizeof(rpdu), rpLen);
    if (!ok) {
        _server.send(400, "application/json", "{\"ok\":false,\"error\":\"RP-DATA encode failed\"}");
        return;
    }

    String rpHex;
    for (size_t i = 0; i < rpLen; ++i) {
        char tmp[4];
        snprintf(tmp, sizeof(tmp), "%02X%s", rpdu[i], (i + 1 < rpLen) ? " " : "");
        rpHex += tmp;
    }

    bool sentOverIms = false;
    if (_ims.isRegistered() && _swu.state() == SwuState::TUNNEL_UP) {
        static uint8_t sipMsg[1300];
        String innerStr = _swu.innerIp().toString();
        size_t sipLen = _ims.buildSmsMessage(_id, innerStr.c_str(), smsc, rpdu, rpLen, sipMsg, sizeof(sipMsg));
        if (sipLen > 0) {
            extern bool appSendSipPayload(const uint8_t *payload, size_t len);
            sentOverIms = appSendSipPayload(sipMsg, sipLen);
            if (sentOverIms) _swu.appendDiag("SIP TX MESSAGE (SMS MO)");
        }
    }

    uint32_t savedId = _smsStore.add(true, sentOverIms, to.c_str(), appNowTimestamp().c_str(), text.c_str());

    String json = "{\"ok\":true,\"sent\":" + String(sentOverIms ? "true" : "false") +
                  ",\"id\":" + String(savedId) +
                  ",\"len\":" + String(rpLen) +
                  ",\"rpData\":\"" + rpHex + "\"" +
                  ",\"note\":\"" + (sentOverIms ? "Sent SIP MESSAGE over ESP tunnel" : "Saved in LittleFS; IMS not registered yet") + "\"}";
    _server.send(200, "application/json", json);
}

void WebUiServer::handleApiSmsDelete() {
    uint32_t id = static_cast<uint32_t>(strtoul(_server.arg("id").c_str(), nullptr, 10));
    bool ok = _smsStore.removeById(id);
    _server.send(ok ? 200 : 404, "application/json",
                 ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Not found\"}");
}

void WebUiServer::handleApiSmsClear() {
    _smsStore.clear();
    _server.send(200, "application/json", "{\"ok\":true}");
}

void WebUiServer::handleApiCarriers() {
    String json = "{\"profiles\":[";
    for (size_t i = 0; i < _carriers.count(); ++i) {
        const CarrierProfile &c = _carriers.at(i);
        if (i > 0) json += ",";
        json += "{\"mcc\":\"" + jsonEscape(c.mcc) +
                "\",\"mnc\":\"" + jsonEscape(c.mnc) +
                "\",\"name\":\"" + jsonEscape(c.name) +
                "\",\"epdgFqdn\":\"" + jsonEscape(c.epdgFqdn) +
                "\",\"imsDomain\":\"" + jsonEscape(c.imsDomain) +
                "\",\"apn\":\"" + jsonEscape(c.apn) +
                "\",\"initPort\":" + String(c.initPort) +
                ",\"useCertReq\":" + String(c.useCertReq ? "true" : "false") +
                ",\"useEapOnly\":" + String(c.useEapOnly ? "true" : "false") +
                ",\"useInitialContact\":" + String(c.useInitialContact ? "true" : "false") +
                ",\"pcscfAttrType\":" + String(c.pcscfAttrType) +
                ",\"pcscfOverride\":\"" + jsonEscape(c.pcscfOverride) +
                "\",\"paniNodeId\":\"" + jsonEscape(c.paniNodeId) +
                "\",\"securityClientAlg\":\"" + jsonEscape(c.securityClientAlg) +
                "\",\"securityClientEalg\":\"" + jsonEscape(c.securityClientEalg) +
                "\",\"secAgreeOnInitialRegister\":" + String(c.secAgreeOnInitialRegister ? "true" : "false") +
                ",\"smsTargetUri\":\"" + jsonEscape(c.smsTargetUri) +
                "\",\"smscOverride\":\"" + jsonEscape(c.smscOverride) + "\"}";
    }
    json += "]}";
    _server.send(200, "application/json", json);
}

void WebUiServer::handleApiCarriersSave() {
    CarrierProfile p;
    snprintf(p.mcc, sizeof(p.mcc), "%s", _server.arg("mcc").c_str());
    snprintf(p.mnc, sizeof(p.mnc), "%s", _server.arg("mnc").c_str());
    // Start from an existing profile so fields without controls in the form
    // (ePDG/IMS overrides and P-CSCF address) survive an SMS target update.
    CarrierProfile existing = _carriers.resolve(p.mcc, p.mnc);
    if (existing.name[0] && strncmp(existing.name, "Generic ", 8) != 0) p = existing;
    snprintf(p.mcc, sizeof(p.mcc), "%s", _server.arg("mcc").c_str());
    snprintf(p.mnc, sizeof(p.mnc), "%s", _server.arg("mnc").c_str());
    snprintf(p.name, sizeof(p.name), "%s", _server.arg("name").c_str());
    snprintf(p.epdgFqdn, sizeof(p.epdgFqdn), "%s", _server.arg("epdgFqdn").c_str());
    snprintf(p.imsDomain, sizeof(p.imsDomain), "%s", _server.arg("imsDomain").c_str());
    String apn = _server.arg("apn");
    snprintf(p.apn, sizeof(p.apn), "%s", apn.length() ? apn.c_str() : "ims");
    p.initPort = (_server.arg("initPort").toInt() == 4500) ? 4500 : 500;
    p.useCertReq = (_server.arg("useCertReq") == "1" || _server.arg("useCertReq") == "true");
    p.useEapOnly = (_server.arg("useEapOnly") == "1" || _server.arg("useEapOnly") == "true");
    p.useInitialContact = (_server.arg("useInitialContact") == "1" || _server.arg("useInitialContact") == "true");
    p.pcscfAttrType = (_server.arg("pcscfAttrType").toInt() == 16384) ? 16384 : 20;
    if (_server.hasArg("pcscfOverride")) {
        snprintf(p.pcscfOverride, sizeof(p.pcscfOverride), "%s", _server.arg("pcscfOverride").c_str());
    }
    snprintf(p.paniNodeId, sizeof(p.paniNodeId), "%s", _server.arg("paniNodeId").c_str());
    snprintf(p.securityClientAlg, sizeof(p.securityClientAlg), "%s", _server.arg("securityClientAlg").c_str());
    snprintf(p.securityClientEalg, sizeof(p.securityClientEalg), "%s", _server.arg("securityClientEalg").c_str());
    p.secAgreeOnInitialRegister = (_server.arg("secAgreeOnInitialRegister") == "1" || _server.arg("secAgreeOnInitialRegister") == "true");
    snprintf(p.smsTargetUri, sizeof(p.smsTargetUri), "%s", _server.arg("smsTargetUri").c_str());
    if (_server.hasArg("smscOverride")) {
        String smsc = _server.arg("smscOverride");
        smsc.trim();
        const char *digits = smsc.c_str();
        if (*digits == '+') ++digits;
        if (smsc.length() >= sizeof(p.smscOverride) ||
            (smsc.length() && (!*digits || strspn(digits, "0123456789") != strlen(digits)))) {
            _server.send(400, "application/json", "{\"ok\":false,\"error\":\"SMSC non valido. Usa cifre con un + iniziale facoltativo.\"}");
            return;
        }
        snprintf(p.smscOverride, sizeof(p.smscOverride), "%s", smsc.c_str());
    }

    bool ok = _carriers.upsert(p);
    _server.send(ok ? 200 : 400, "application/json",
                 ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Invalid MCC/MNC or store full\"}");
}

void WebUiServer::handleApiCarriersDelete() {
    bool ok = _carriers.remove(_server.arg("mcc").c_str(), _server.arg("mnc").c_str());
    _server.send(ok ? 200 : 404, "application/json",
                 ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"Not found\"}");
}
