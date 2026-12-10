#include <Arduino.h>
#include <WiFi.h>
#include <WiFiManager.h>
#include <ArduinoOTA.h>
#include <WebServer.h>
#include "integrity.h"

WebServer server(80);

const char* OTA_PASSWORD = "FIRMWARE_OTA_PASSWORD";

void handleRoot() {
    server.send(200, "text/plain", "FIRMWARE GUARD ONLINE");
}

void handleHash() {
    uint8_t hash[32];

    if (!calculateFirmwareHash(hash)) {
        server.send(500, "text/plain", "HASH_ERROR");
        return;
    }

    String hashString;

    for (int i = 0; i < 32; i++) {
        if (hash[i] < 16) {
            hashString += "0";
        }
        hashString += String(hash[i], HEX);
    }

    hashString.toUpperCase();
    server.send(200, "text/plain", hashString);
}

void setup() {
  Serial.begin(115200);
  delay(2000);

    Serial.println();
    Serial.println("================================");
    Serial.println("IoT FIRMWARE INTEGRITY VERIFICATION");
    Serial.println("================================");

    initializeIntegrity();

    Serial.println("Checking firmware integrity...");

    if (verifyFirmwareIntegrity()) {
        Serial.println("INTEGRITY CHECK: SUCCESS");
    } else {
        Serial.println("INTEGRITY CHECK: FAILED");
    }

    Serial.println("Connecting to Wi-Fi...");

    WiFiManager wifiManager;

    if (!wifiManager.autoConnect("FIRMWARE-GUARD-SETUP", "WIFI_SETUP_PASSWORD")) {
        Serial.println("Wi-Fi connection failed. Restarting...");
        delay(3000);
        ESP.restart();
    }

    Serial.println("Wi-Fi connected!");
    Serial.print("IP Address: ");
    Serial.println(WiFi.localIP());

    ArduinoOTA.setHostname("FIRMWARE-GUARD");
    ArduinoOTA.setPassword(OTA_PASSWORD);

    ArduinoOTA.onStart([]() {
        Serial.println("OTA UPDATE STARTED");
    });

    ArduinoOTA.onEnd([]() {
        Serial.println("OTA UPDATE COMPLETED");
    });

    ArduinoOTA.onError([](ota_error_t error) {
        Serial.printf("OTA ERROR: %u\n", error);
    });

    ArduinoOTA.begin();

    server.on("/", handleRoot);
    server.on("/hash", handleHash);
    server.begin();

    Serial.println("HTTP SERVER STARTED");
    Serial.println("OTA READY");
    Serial.println("FIRMWARE GUARD ONLINE");
}

void loop() {
    ArduinoOTA.handle();
    server.handleClient();

    static unsigned long previousMillis = 0;

    if (millis() - previousMillis >= 10000) {
        previousMillis = millis();
        Serial.println("Integrity monitoring system: RUNNING");
    }

    delay(2);
}