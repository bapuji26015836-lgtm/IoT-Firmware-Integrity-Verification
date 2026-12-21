"""Forensic integrity & validation demonstration for IoT Firmware Integrity Verification."""

import csv
import hashlib
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "dashboard"))

from integrity_checker import compare_hashes  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def demonstrate_firmware_binary_forensics() -> bool:
    print("=== 1. FIRMWARE BINARY FORENSIC VALIDATION ===")
    fw_path = PROJECT_ROOT / "firmware_backup" / "firmware.bin"
    trusted_path = PROJECT_ROOT / "trusted_hash.txt"

    fw_bytes = fw_path.read_bytes()
    trusted_hash = trusted_path.read_text(encoding="utf-8").strip().upper()

    payload = fw_bytes[:-32]
    trailer_digest = fw_bytes[-32:].hex().upper()
    computed_payload_sha256 = sha256_bytes(payload)
    computed_full_sha256 = sha256_bytes(fw_bytes)

    print(f"Binary path          : {fw_path.relative_to(PROJECT_ROOT)}")
    print(f"Total file size      : {len(fw_bytes):,} bytes")
    print(f"ESP32 image magic    : 0x{fw_bytes[0]:02X} (expected 0xE9)")
    print(f"Full-file SHA-256    : {computed_full_sha256}")
    print(f"Payload[:-32] SHA256 : {computed_payload_sha256}")
    print(f"Embedded trailer[-32]: {trailer_digest}")
    print(f"trusted_hash.txt     : {trusted_hash}")

    verdict_trailer = compare_hashes(computed_payload_sha256, trailer_digest)
    verdict_trusted = compare_hashes(computed_payload_sha256, trusted_hash)
    print(f"Payload vs Trailer   : {verdict_trailer}")
    print(f"Payload vs Trusted   : {verdict_trusted}")

    # Non-destructive in-memory 1-bit flip demonstration (avalanche effect)
    tampered_payload = bytearray(payload)
    tampered_payload[0x100] ^= 0x01
    tampered_sha256 = sha256_bytes(bytes(tampered_payload))
    verdict_bitflip = compare_hashes(tampered_sha256, trusted_hash)
    differing_hex_chars = sum(
        1 for a, b in zip(tampered_sha256, trusted_hash) if a != b
    )
    print("\n--- In-Memory 1-Bit Tamper Simulation (offset 0x100 ^= 0x01) ---")
    print(f"Tampered SHA-256     : {tampered_sha256}")
    print(f"Hex chars differing  : {differing_hex_chars} / 64")
    print(f"compare_hashes()     : {verdict_bitflip}")

    return (
        fw_bytes[0] == 0xE9
        and verdict_trailer == "VERIFIED"
        and verdict_trusted == "VERIFIED"
        and verdict_bitflip == "TAMPERED"
    )


def demonstrate_dataset_replay() -> bool:
    print("\n=== 2. TIMESTAMPED EVIDENCE DATASET REPLAY VALIDATION ===")
    csv_path = Path(__file__).resolve().parent / "sample_timestamped_evidence.csv"
    all_matched = True

    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            expected = row["verdict"]
            if expected == "INFO":
                print(
                    f"{row['record_id']} | {row['timestamp_ist']} | "
                    f"{row['event_type']:26s} | INFO (non-hash event)"
                )
                continue

            actual = compare_hashes(row["observed_sha256"], row["trusted_sha256"])
            ok = actual == expected
            all_matched = all_matched and ok
            print(
                f"{row['record_id']} | {row['timestamp_ist']} | "
                f"{row['event_type']:26s} | actual={actual:8s} expected={expected:8s} | "
                f"{'PASS' if ok else 'FAIL'}"
            )

    return all_matched


def write_and_verify_manifest() -> bool:
    print("\n=== 3. EVIDENCE CHAIN-OF-CUSTODY MANIFEST ===")
    evidence_dir = Path(__file__).resolve().parent
    manifest_path = evidence_dir / "evidence_manifest.sha256"

    targets = [
        PROJECT_ROOT / "trusted_hash.txt",
        PROJECT_ROOT / "firmware_backup" / "firmware.bin",
        PROJECT_ROOT / "src" / "main.cpp",
        PROJECT_ROOT / "src" / "integrity.cpp",
        PROJECT_ROOT / "dashboard" / "dashboard.py",
        PROJECT_ROOT / "dashboard" / "integrity_checker.py",
        evidence_dir / "sample_timestamped_evidence.csv",
        evidence_dir / "sample_timestamped_evidence.jsonl",
    ]

    lines = []
    for path in targets:
        digest = sha256_file(path)
        rel = path.relative_to(PROJECT_ROOT).as_posix()
        lines.append(f"{digest}  {rel}")
        print(f"{digest}  {rel}")

    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Immediately verify every recorded manifest digest
    verified = True
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        expected_digest, rel_path = line.split("  ", 1)
        actual_digest = sha256_file(PROJECT_ROOT / rel_path)
        if expected_digest != actual_digest:
            verified = False
    print(f"Manifest written to  : {manifest_path.relative_to(PROJECT_ROOT)}")
    print(f"Manifest self-check  : {'PASS' if verified else 'FAIL'}")
    return verified


def main() -> int:
    ok_bin = demonstrate_firmware_binary_forensics()
    ok_ds = demonstrate_dataset_replay()
    ok_mf = write_and_verify_manifest()
    overall = ok_bin and ok_ds and ok_mf
    print(f"\nOVERALL VALIDATION RESULT: {'PASS' if overall else 'FAIL'}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
