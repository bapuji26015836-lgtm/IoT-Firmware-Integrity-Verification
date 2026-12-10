import serial
import threading
import queue


class SerialReader:
    def __init__(self, port="COM6", baud_rate=115200):
        self.port = port
        self.baud_rate = baud_rate
        self.connection = None
        self.running = False
        self.data_queue = queue.Queue()

    def connect(self):
        try:
            self.connection = serial.Serial(
                self.port,
                self.baud_rate,
                timeout=1
            )
            self.running = True

            self.worker = threading.Thread(
                target=self._read_data,
                daemon=True
            )
            self.worker.start()

            return True

        except serial.SerialException as error:
            self.data_queue.put(("ERROR", str(error)))
            return False

    def _read_data(self):
        while self.running:
            try:
                line = self.connection.readline().decode(
                    "utf-8", errors="ignore"
                ).strip()

                if line == "HASH_START":
                    received_hash = self.connection.readline().decode(
                        "utf-8", errors="ignore"
                    ).strip()

                    end_marker = self.connection.readline().decode(
                        "utf-8", errors="ignore"
                    ).strip()

                    if end_marker == "HASH_END":
                        self.data_queue.put(("HASH", received_hash))

            except (serial.SerialException, OSError) as error:
                self.data_queue.put(("ERROR", str(error)))
                self.running = False

    def get_data(self):
        try:
            return self.data_queue.get_nowait()
        except queue.Empty:
            return None

    def disconnect(self):
        self.running = False

        if self.connection and self.connection.is_open:
            self.connection.close()