#ifndef INTEGRITY_H
#define INTEGRITY_H

#include <Arduino.h>

// Initialize the integrity verification system
void initializeIntegrity();

// Calculate firmware SHA-256 hash
bool calculateFirmwareHash(uint8_t *hash);

// Display the calculated hash
void displayHash(const uint8_t *hash);

// Verify firmware integrity
bool verifyFirmwareIntegrity();

#endif