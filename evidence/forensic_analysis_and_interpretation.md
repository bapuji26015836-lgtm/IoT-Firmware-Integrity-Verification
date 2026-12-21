# Forensic Analysis, Interpretation, and Integrity Validation Report
**Project:** IoT Firmware Integrity Verification (`IoT_Firmware_Integrity`)  
**Target Device:** ESP32-S3 (`esp32-s3-devkitc-1`)  
**Monitoring Host Endpoint:** `10.220.31.127` (HTTP `/hash` & `ArduinoOTA`)

---

## 1. Evidence Inventory & Provenance

| Artifact | Location | Provenance | SHA-256 (File-Level) |
| :--- | :--- | :--- | :--- |
| Trusted baseline hash | `trusted_hash.txt` | Observed project file | `65830398B0892914D25D98F23C16B03BF4320FAAB285291C29A0D336B8317892` |
| Approved firmware backup | `firmware_backup/firmware.bin` | Observed project file (1,118,688 bytes) | `B884247E3570DFB48F0F4245D3985DE0F7F7D315351C0EB4BF7CD197D0B6D610` |
| Device firmware source | `src/main.cpp`, `src/integrity.cpp` | Observed project source | `D748BDF17C...` / `24A4FD14B5...` |
| Host comparator & GUI | `dashboard/integrity_checker.py`, `dashboard/dashboard.py` | Observed project source | `74710A2065...` / `56AADD005A...` |
| Dashboard screenshots | `01_integrity_verified.png`, `02_tampering_detected.png` | User-supplied runtime evidence | Captured from `Firmware Guard` UI |
| Sample timestamped dataset | `evidence/sample_timestamped_evidence.csv`, `.jsonl` | Structured dataset (`OBSERVED_ARTIFACT` hashes + `SIMULATED_SAMPLE` timestamps) | `D0B0491509...` / `8A6F5A47EE...` |

> **Provenance Note:** In the current `dashboard/dashboard.py` implementation, `self.history.insert(tk.END, f"{result}: {value}")` logs verdicts and hashes without wall-clock timestamps. Accordingly, `sample_timestamped_evidence.csv` and `.jsonl` explicitly tag each row in `evidence_origin` as `OBSERVED_ARTIFACT` (real hashes/events from `firmware_backup/firmware.bin`, `trusted_hash.txt`, and both dashboard screenshots) or `SIMULATED_SAMPLE` (reconstructed chronological events and validation test cases).

---

## 2. Cryptographic Anatomy of `firmware_backup/firmware.bin`

A naive whole-file hash of `firmware_backup/firmware.bin` yields `B884247E3570DFB48F0F4245D3985DE0F7F7D315351C0EB4BF7CD197D0B6D610`, which differs from `trusted_hash.txt` (`28A4EB9625DE50E6D084BAE8F9F0D870D413D7E55E1E7C6D9F3008C84A94B9DD`). Binary inspection resolves this discrepancy:

1. **Image Header (`offset 0x00..0x0F`):** Starts with `E9 06 02 3F 58 5B 37 40 EE 00 00 00 09 00 00 00` — byte `0xE9` confirms a valid ESP32-series application image header.
2. **Image Payload (`bytes 0..1,118,655` / `d[:-32]`):** Hashing the 1,118,656-byte ESP image payload excluding the final 32 bytes produces:
   `28A4EB9625DE50E6D084BAE8F9F0D870D413D7E55E1E7C6D9F3008C84A94B9DD`
3. **Appended SHA-256 Trailer (`bytes 1,118,656..1,118,687` / `d[-32:]`):** The final 32 bytes embedded inside `firmware.bin` are literally:
   `28A4EB9625DE50E6D084BAE8F9F0D870D413D7E55E1E7C6D9F3008C84A94B9DD`
4. **Device Alignment:** In `src/integrity.cpp`, `calculateFirmwareHash()` calls `esp_ota_get_running_partition()` followed by `esp_partition_get_sha256(partition, hash)`. This matches the exact 64-character digest stored in `trusted_hash.txt` and reported on `/hash` in Screenshot 1 (`01_integrity_verified.png`).

---

## 3. Forensic Analysis & Interpretation of Evidence Events

### 3.1 Baseline Verified State (`EV-001` – `EV-004`)
- **Observed Data:** `GET http://10.220.31.127/hash` returned `28A4EB9625DE50E6D084BAE8F9F0D870D413D7E55E1E7C6D9F3008C84A94B9DD` (64 hex characters).
- **Interpretation:** `compare_hashes()` returned `VERIFIED`. The active OTA application partition running in flash on `ESP32-S3` is bit-identical (under SHA-256 collision resistance) to the approved backup image `firmware_backup/firmware.bin` (`d[:-32]`).

### 3.2 Tampering / Unauthorized Firmware Divergence (`EV-006` – `EV-007`)
- **Observed Data (Screenshot 2):** After network firmware modification (`ArduinoOTA`), `GET http://10.220.31.127/hash` returned:
  `18BF0DFCC23C8974614A3EBE451042F11290A5A2F40C37F3333F07F3AB9996E4`
  against trusted baseline:
  `28A4EB9625DE50E6D084BAE8F9F0D870D413D7E55E1E7C6D9F3008C84A94B9DD`
- **Also Noted in Technical Report Section 10:** An earlier OTA test run recorded prefix/suffix `37D913...779C63DE` before USB recovery restored `28A4EB...A94B9DD`.
- **Forensic Interpretation:**
  - **What is proven:** The active running partition image on flash changed after the baseline session (`TAMPERED`), triggering `TAMPERING DETECTED` in `Firmware Guard`. Because `ArduinoOTA` writes new firmware to the inactive OTA slot and updates the `otadata` boot selection on reboot, a post-OTA boot switches `esp_ota_get_running_partition()` to the modified partition.
  - **What hash comparison alone does *not* prove:** As noted in the Technical Report (Sections 7 & 13), SHA-256 mismatch establishes *modification*, not *attribution* (who pushed the OTA update), *intent* (malicious implant vs unapproved developer build), or *non-app-partition persistence* (changes in NVS, SPIFFS/LittleFS, or bootloader).

### 3.3 Recovery & Post-Restoration Validation (`EV-009` – `EV-010`)
- Re-flashing the approved binary via USB (`esptool` on `COM8`) overwrites the active partition with the known-good image and returns `esp_partition_get_sha256()` to `28A4EB9625DE50E6D084BAE8F9F0D870D413D7E55E1E7C6D9F3008C84A94B9DD` (`VERIFIED`).

---

## 4. Code-Level Forensic Gaps & Attack Surface Findings

Reviewing the project source files identifies concrete evidentiary and security gaps relevant to digital forensics:

1. **Missing Timestamps & Deduplicated Polling Logs (`dashboard/dashboard.py`):**
   - `WirelessHashReader._poll()` only queues `("HASH", value)` when `value != self.last_hash` (lines 39–41), and `check_serial_data()` inserts `f"{result}: {value}"` without a timestamp (line 470).
   - **Forensic impact:** Investigators cannot determine *when* tampering began, *how long* the tampered image remained active, or whether polling continued silently between state changes.
2. **Unauthenticated Plaintext HTTP Transport (`src/main.cpp`):**
   - `WebServer server(80)` exposes `/hash` over unencrypted, unauthenticated HTTP (`server.send(200, "text/plain", hashString)`).
   - **Forensic impact:** A compromised firmware image—or an on-path network attacker—could spoof the baseline string `28A4EB...A94B9DD` and defeat remote verification.
3. **Credential Macro Bypass in `src/main.cpp`:**
   - `include/secrets.h` defines `#define FIRMWARE_OTA_PASSWORD` and `#define WIFI_SETUP_PASSWORD`, but `src/main.cpp` does not `#include "secrets.h"`. Instead, line 10 sets `const char* OTA_PASSWORD = "FIRMWARE_OTA_PASSWORD";` and line 61 passes literal `"WIFI_SETUP_PASSWORD"`, leaving literal placeholder strings active unless `secrets.h` is included.
4. **Input Validation Boundary (`dashboard/integrity_checker.py`):**
   - `compare_hashes()` checks `len(received_hash) != 64` (returning `"INVALID"`), so non-64-char strings such as `"HASH_ERROR"` or truncated values (`EV-005`, `EV-008`) are safely rejected rather than misclassified as `"VERIFIED"`. (Adding a hex-character regex check `^[0-9A-F]{64}$` would further reject 64-character non-hex strings.)
5. **Unprotected Host Baseline (`trusted_hash.txt`):**
   - Stored in plaintext on the workstation without digital signature or hardware root of trust; local tampering with `trusted_hash.txt` would silently accept an attacker's firmware hash.

---

## 5. Integrity & Validation Demonstration Results

Executing `python evidence/validate_evidence.py` verified three forensic properties against the actual project files:

1. **Firmware Binary Cross-Check:**
   - `firmware_backup/firmware.bin` (`1,118,688` bytes, magic `0xE9`) payload `[:-32]` SHA-256 = `28A4EB9625DE50E6D084BAE8F9F0D870D413D7E55E1E7C6D9F3008C84A94B9DD`.
   - Matches both the embedded 32-byte trailer (`d[-32:]`) and `trusted_hash.txt` (`compare_hashes()` -> `VERIFIED`).
2. **Avalanche Effect / 1-Bit Tamper Simulation (In-Memory, Non-Destructive):**
   - Flipping 1 bit at offset `0x100` (`^= 0x01`) in the firmware payload produced `90E636AF7ABD79C51D080F50164113A2EB66D84F0475CFE64372DF9D095C2C2E`, changing **63 of 64** hexadecimal characters and immediately returning `TAMPERED`.
3. **Dataset Replay & Chain-of-Custody Manifest:**
   - All hash-bearing records (`EV-001`, `EV-002`, `EV-004`, `EV-005`, `EV-007`, `EV-008`, `EV-009`, `EV-010`) matched their expected verdicts (`VERIFIED`, `TAMPERED`, `INVALID`) when replayed through `dashboard/integrity_checker.py`.
   - All 8 artifact digests in `evidence/evidence_manifest.sha256` passed self-verification (`PASS`).
