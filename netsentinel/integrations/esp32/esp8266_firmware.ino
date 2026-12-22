/*
 * NetSentinel - ESP8266EX Auxiliary Security Controller Firmware
 * Compatible with NodeMCU / Wemos D1 Mini / ESP8266EX (e.g. CH340 on /dev/ttyUSB0)
 *
 * Sends HMAC-SHA256 authenticated heartbeats & enclosure tamper alerts
 * to NetSentinel's POST /api/esp32/telemetry endpoint every 5 seconds.
 *
 * Required Arduino Board Package:
 *   esp8266 by ESP8266 Community (includes ESP8266WiFi, ESP8266HTTPClient, BearSSL)
 */

#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClient.h>
#include <bearssl/bearssl_hmac.h>

// ── Wi-Fi & NetSentinel Server Configuration ───────────────────────────────
const char* WIFI_SSID     = "ABHI 🤍";
const char* WIFI_PASS     = "abhil2233";
const char* SERVER_URL    = "http://10.72.81.222:8000/api/esp32/telemetry";
const char* API_SECRET    = "esp32-authenticated-key-sec-99";
const char* FIRMWARE_VER  = "v1.4.2-esp8266";

// ── NodeMCU / ESP8266 Pin Definitions ──────────────────────────────────────
#define PIN_LED_RED     5   // D1
#define PIN_LED_GREEN   4   // D2
#define PIN_LED_BLUE    14  // D5
#define PIN_BUZZER      12  // D6
#define PIN_TAMPER_SW   13  // D7 (connect switch between D7 and GND)

const unsigned long HEARTBEAT_INTERVAL_MS = 5000;
unsigned long lastSendMs = 0;
volatile bool tamperTriggered = false;

IRAM_ATTR void onTamperInterrupt() {
  tamperTriggered = true;
}

void setRGB(bool r, bool g, bool b) {
  digitalWrite(PIN_LED_RED, r ? HIGH : LOW);
  digitalWrite(PIN_LED_GREEN, g ? HIGH : LOW);
  digitalWrite(PIN_LED_BLUE, b ? HIGH : LOW);
}

String computeHmacSha256(const String& message, const char* secret) {
  uint8_t hmacOut[32];
  br_hmac_key_context kc;
  br_hmac_context ctx;

  br_hmac_key_init(&kc, &br_sha256_vtable, secret, strlen(secret));
  br_hmac_init(&ctx, &kc, 0);
  br_hmac_update(&ctx, message.c_str(), message.length());
  br_hmac_out(&ctx, hmacOut);

  char hexBuf[65];
  for (int i = 0; i < 32; i++) {
    sprintf(&hexBuf[i * 2], "%02x", hmacOut[i]);
  }
  hexBuf[64] = '\0';
  return String(hexBuf);
}

bool sendTelemetry(bool tamperOpen) {
  if (WiFi.status() != WL_CONNECTED) {
    return false;
  }

  // Integer timestamp & exact Python json.dumps formatting so backend HMAC matches
  unsigned long ts = (unsigned long)(millis() / 1000UL) + 1700000000UL;
  String health = tamperOpen ? "TAMPER_ALERT" : "HEALTHY";
  String tamperJson = tamperOpen ? "true" : "false";

  String payloadStr = "{\"firmware_version\": \"" + String(FIRMWARE_VER) +
                      "\", \"health\": \"" + health +
                      "\", \"tamper_switch_triggered\": " + tamperJson + "}";

  String sig = computeHmacSha256(String(ts) + ":" + payloadStr, API_SECRET);

  String body = "{\"timestamp\": " + String(ts) +
                ", \"signature\": \"" + sig +
                "\", \"payload\": " + payloadStr + "}";

  WiFiClient client;
  HTTPClient http;
  if (!http.begin(client, SERVER_URL)) {
    return false;
  }
  http.addHeader("Content-Type", "application/json");
  int code = http.POST(body);
  String resp = http.getString();
  http.end();

  Serial.print("[ESP8266] POST ");
  Serial.print(code);
  Serial.print(" -> ");
  Serial.println(resp);

  return code >= 200 && code < 300;
}

void setup() {
  Serial.begin(115200);
  delay(100);

  pinMode(LED_BUILTIN, OUTPUT);
  pinMode(PIN_LED_RED, OUTPUT);
  pinMode(PIN_LED_GREEN, OUTPUT);
  pinMode(PIN_LED_BLUE, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  pinMode(PIN_TAMPER_SW, INPUT_PULLUP);
  attachInterrupt(digitalPinToInterrupt(PIN_TAMPER_SW), onTamperInterrupt, FALLING);

  setRGB(false, false, true); // Blue while connecting Wi-Fi
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  Serial.print("\n[ESP8266] Connecting to Wi-Fi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(400);
    Serial.print(".");
  }
  Serial.print("\n[ESP8266] Connected! IP: ");
  Serial.println(WiFi.localIP());

  setRGB(false, true, false); // Green = ready
  sendTelemetry(false);
  lastSendMs = millis();
}

void loop() {
  if (tamperTriggered) {
    tamperTriggered = false;
    setRGB(true, false, true); // Magenta alert
    tone(PIN_BUZZER, 2800, 350);
    sendTelemetry(true);
    lastSendMs = millis();
  }

  unsigned long now = millis();
  if (now - lastSendMs >= HEARTBEAT_INTERVAL_MS) {
    lastSendMs = now;
    digitalWrite(LED_BUILTIN, LOW); // Blink onboard LED
    bool ok = sendTelemetry(false);
    digitalWrite(LED_BUILTIN, HIGH);
    setRGB(!ok, ok, false); // Green if host reachable, Red if offline
  }
}
