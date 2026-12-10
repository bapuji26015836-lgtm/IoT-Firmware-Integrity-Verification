import serial
import time

PORT = "COM6"
BAUD_RATE = 115200
TRUSTED_HASH_FILE = "trusted_hash.txt"

GREEN = "\033[92m"
RED = "\033[91m"
RESET = "\033[0m"

def load_trusted_hash():
    with open(TRUSTED_HASH_FILE, "r") as file:
        return file.read().strip().upper()

def main():
    trusted_hash = load_trusted_hash()

    print("========================================")
    print(" IoT FIRMWARE INTEGRITY VERIFICATION")
    print("========================================")
    print("Waiting for ESP32-S3...")
    print("Press Ctrl+C to stop.\n")

    try:
        with serial.Serial(PORT, BAUD_RATE, timeout=1) as esp:
            time.sleep(2)
            esp.reset_input_buffer()

            while True:
                line = esp.readline().decode(
                    "utf-8", errors="ignore"
                ).strip()

                if line == "HASH_START":
                    received_hash = esp.readline().decode(
                        "utf-8", errors="ignore"
                    ).strip().upper()

                    end_marker = esp.readline().decode(
                        "utf-8", errors="ignore"
                    ).strip()

                    if end_marker != "HASH_END":
                        print("ERROR: Invalid hash format")
                        continue

                    print("\nFirmware SHA-256:", received_hash)

                    if received_hash == trusted_hash:
                        print(GREEN + "STATUS: FIRMWARE INTEGRITY VERIFIED" + RESET)
                    else:
                        print(RED + "WARNING: FIRMWARE TAMPERING DETECTED" + RESET)

                    print("----------------------------------------")

    except KeyboardInterrupt:
        print("\nVerification monitoring stopped.")

    except serial.SerialException as error:
        print("Serial connection error:", error)

    except FileNotFoundError:
        print("ERROR: trusted_hash.txt not found.")

if __name__ == "__main__":
    main()