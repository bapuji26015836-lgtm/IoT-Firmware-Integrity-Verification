#include <Arduino.h>
#include "integrity.h"
#include <esp_ota_ops.h>
#include <esp_partition.h>

void initializeIntegrity() {
    Serial.println("Initializing Integrity System...");
}

bool calculateFirmwareHash(uint8_t *hash) {
    const esp_partition_t *partition = esp_ota_get_running_partition();

    if (partition == nullptr) {
        Serial.println("Running partition not found!");
        return false;
    }

    return esp_partition_get_sha256(partition, hash) == ESP_OK;
}

void displayHash(const uint8_t *hash) {
    Serial.println("HASH_START");

    for (int i = 0; i < 32; i++) {
        if (hash[i] < 16) {
            Serial.print("0");
        }

        Serial.print(hash[i], HEX);
    }

    Serial.println();
    Serial.println("HASH_END");
}

bool verifyFirmwareIntegrity() {
    uint8_t hash[32];

    if (!calculateFirmwareHash(hash)) {
        Serial.println("Hash calculation failed!");
        return false;
    }

    displayHash(hash);
    Serial.println("Hash calculated successfully.");

    return true;
}