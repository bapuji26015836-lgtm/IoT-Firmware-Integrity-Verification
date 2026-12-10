import tkinter as tk
from tkinter import ttk
from pathlib import Path

import urllib.request
import threading
import queue
import time

from integrity_checker import compare_hashes
class WirelessHashReader:
    def __init__(self, ip_address, interval=3):
        self.ip_address = ip_address
        self.interval = interval
        self.data_queue = queue.Queue()
        self.running = False
        self.worker = None
        self.last_hash = None
        self.error_reported = False

    def connect(self):
        self.running = True
        self.worker = threading.Thread(
            target=self._poll,
            daemon=True
        )
        self.worker.start()
        return True

    def _poll(self):
        while self.running:
            try:
                url = f"http://{self.ip_address}/hash"

                with urllib.request.urlopen(url, timeout=3) as response:
                    value = response.read().decode("utf-8").strip().upper()

                if len(value) != 64:
                    raise ValueError("Invalid SHA-256 hash received")

                if value != self.last_hash:
                    self.data_queue.put(("HASH", value))
                    self.last_hash = value

                self.error_reported = False

            except Exception as error:
                if not self.error_reported:
                    self.data_queue.put(("ERROR", str(error)))
                    self.error_reported = True

            time.sleep(self.interval)

    def get_data(self):
        try:
            return self.data_queue.get_nowait()
        except queue.Empty:
            return None

    def disconnect(self):
        self.running = False


class IntegrityDashboard:

    BG = "#0B1220"
    PANEL = "#1E293B"
    PANEL_DARK = "#111827"
    BORDER = "#334155"
    WHITE = "#F1F5F9"
    MUTED = "#94A3B8"
    BLUE = "#38BDF8"
    GREEN = "#22C55E"
    AMBER = "#F59E0B"
    RED = "#EF4444"
    PURPLE = "#A78BFA"

    def __init__(self, root):
        self.root = root
        self.root.title("Firmware Guard | IoT Security Monitor")
        self.root.geometry("1050x800")
        self.root.minsize(850, 700)
        self.root.configure(bg=self.BG)

        self.reader = None
        self.trusted_hash = self.load_trusted_hash()

        self.setup_style()
        self.create_interface()
        self.check_serial_data()

    def load_trusted_hash(self):
        hash_file = (
            Path(__file__).resolve().parent.parent
            / "trusted_hash.txt"
        )

        try:
            return hash_file.read_text().strip().upper()
        except FileNotFoundError:
            return ""

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Connect.TButton",
            font=("Arial", 11, "bold"),
            foreground=self.WHITE,
            background="#2563EB",
            padding=(20, 12),
            borderwidth=0
        )

        style.map(
            "Connect.TButton",
            background=[("active", "#1D4ED8"),
                        ("disabled", "#475569")],
            foreground=[("disabled", "#CBD5E1")]
        )

    def make_panel(self, parent):
        return tk.Frame(
            parent,
            bg=self.PANEL,
            highlightbackground=self.BORDER,
            highlightthickness=1
        )

    def make_heading(self, parent, text, color=None):
        return tk.Label(
            parent,
            text=text,
            font=("Arial", 10, "bold"),
            fg=color or self.MUTED,
            bg=self.PANEL
        )

    def create_interface(self):

        # Main layout
        main = tk.Frame(self.root, bg=self.BG)
        main.pack(fill="both", expand=True, padx=28, pady=22)

        # Header
        header = tk.Frame(main, bg=self.BG)
        header.pack(fill="x", pady=(0, 22))

        title_area = tk.Frame(header, bg=self.BG)
        title_area.pack(side="left")

        tk.Label(
            title_area,
            text="FIRMWARE GUARD",
            font=("Arial", 23, "bold"),
            fg=self.WHITE,
            bg=self.BG
        ).pack(anchor="w")

        tk.Label(
            title_area,
            text="IoT FIRMWARE INTEGRITY MONITORING SYSTEM",
            font=("Arial", 9),
            fg=self.MUTED,
            bg=self.BG
        ).pack(anchor="w", pady=4)

        self.monitor_badge = tk.Label(
            header,
            text="MONITOR READY",
            font=("Arial", 9, "bold"),
            fg=self.GREEN,
            bg=self.PANEL,
            padx=14,
            pady=9
        )
        self.monitor_badge.pack(side="right", pady=8)

        # Status cards
        status_row = tk.Frame(main, bg=self.BG)
        status_row.pack(fill="x", pady=(0, 18))

        status_row.columnconfigure(0, weight=1)
        status_row.columnconfigure(1, weight=1)

        device_card = self.make_panel(status_row)
        device_card.grid(
            row=0, column=0, sticky="nsew", padx=(0, 8)
        )

        integrity_card = self.make_panel(status_row)
        integrity_card.grid(
            row=0, column=1, sticky="nsew", padx=(8, 0)
        )

        self.make_heading(
            device_card, "DEVICE CONNECTION"
        ).pack(anchor="w", padx=18, pady=(16, 7))

        self.connection_label = tk.Label(
            device_card,
            text="DISCONNECTED",
            font=("Arial", 18, "bold"),
            fg=self.BLUE,
            bg=self.PANEL
        )
        self.connection_label.pack(anchor="w", padx=18)

        tk.Label(
            device_card,
            text="ESP32-S3  |  Wi-Fi",
            font=("Arial", 9),
            fg=self.MUTED,
            bg=self.PANEL
        ).pack(anchor="w", padx=18, pady=(5, 16))

        self.make_heading(
            integrity_card, "FIRMWARE INTEGRITY"
        ).pack(anchor="w", padx=18, pady=(16, 7))

        self.status_label = tk.Label(
            integrity_card,
            text="WAITING FOR VERIFICATION",
            font=("Arial", 16, "bold"),
            fg=self.AMBER,
            bg=self.PANEL
        )
        self.status_label.pack(anchor="w", padx=18)

        tk.Label(
            integrity_card,
            text="SHA-256 HASH COMPARISON",
            font=("Arial", 9),
            fg=self.MUTED,
            bg=self.PANEL
        ).pack(anchor="w", padx=18, pady=(5, 16))

        # Hash details panel
        hash_panel = self.make_panel(main)
        hash_panel.pack(fill="x", pady=(0, 18))

        tk.Label(
            hash_panel,
            text="FIRMWARE HASH DETAILS",
            font=("Arial", 12, "bold"),
            fg=self.WHITE,
            bg=self.PANEL
        ).pack(anchor="w", padx=18, pady=(16, 15))

        self.make_heading(
            hash_panel, "RECEIVED FIRMWARE SHA-256", self.BLUE
        ).pack(anchor="w", padx=18)

        self.received_label = tk.Label(
            hash_panel,
            text="Waiting for ESP32-S3...",
            font=("Consolas", 10),
            fg=self.WHITE,
            bg=self.PANEL,
            wraplength=900,
            justify="left"
        )
        self.received_label.pack(
            anchor="w", padx=18, pady=(7, 16)
        )

        tk.Frame(
            hash_panel,
            bg=self.BORDER,
            height=1
        ).pack(fill="x", padx=18, pady=5)

        self.make_heading(
            hash_panel, "TRUSTED SHA-256 REFERENCE", self.PURPLE
        ).pack(anchor="w", padx=18, pady=(10, 0))

        self.trusted_label = tk.Label(
            hash_panel,
            text=self.trusted_hash or "Trusted hash not found",
            font=("Consolas", 10),
            fg=self.WHITE,
            bg=self.PANEL,
            wraplength=900,
            justify="left"
        )
        self.trusted_label.pack(
            anchor="w", padx=18, pady=(7, 18)
        )

        # Connect button
        button_area = tk.Frame(main, bg=self.BG)
        button_area.pack(fill="x", pady=(0, 18))

        # ESP32-S3 IP Address
        tk.Label(
            button_area,
            text="ESP32-S3 IP ADDRESS",
            font=("Arial", 10, "bold"),
            fg=self.WHITE,
            bg=self.BG
        ).pack(anchor="center", pady=(5, 6))

        self.ip_entry = tk.Entry(
            button_area,
            font=("Arial", 12),
            width=22,
            justify="center",
            bg=self.PANEL_DARK,
            fg=self.WHITE,
            insertbackground=self.WHITE,
            relief="flat"
        )

        self.ip_entry.insert(0, "10.220.31.127")
        self.ip_entry.pack(anchor="center", pady=(0, 12))

        # Wireless Connect Button
        self.connect_button = ttk.Button(
            button_area,
            text="CONNECT ESP32-S3",
            style="Connect.TButton",
            command=self.connect_device
        )

        self.connect_button.pack(anchor="center")
        # History panel
        history_panel = self.make_panel(main)
        history_panel.pack(fill="both", expand=True)

        tk.Label(
            history_panel,
            text="VERIFICATION HISTORY",
            font=("Arial", 12, "bold"),
            fg=self.WHITE,
            bg=self.PANEL
        ).pack(anchor="w", padx=18, pady=(15, 10))

        history_area = tk.Frame(
            history_panel,
            bg=self.PANEL
        )
        history_area.pack(
            fill="both", expand=True, padx=18, pady=(0, 15)
        )

        scrollbar = tk.Scrollbar(history_area)
        scrollbar.pack(side="right", fill="y")

        self.history = tk.Listbox(
            history_area,
            bg=self.PANEL_DARK,
            fg=self.WHITE,
            font=("Consolas", 9),
            selectbackground="#2563EB",
            relief="flat",
            borderwidth=0,
            yscrollcommand=scrollbar.set
        )
        self.history.pack(fill="both", expand=True)

        scrollbar.config(command=self.history.yview)

        self.root.protocol(
            "WM_DELETE_WINDOW",
            self.close_dashboard
        )

    def connect_device(self):
        if self.reader is not None:
            return

        if not self.trusted_hash:
            self.status_label.config(
                text="TRUSTED HASH MISSING",
                fg=self.RED
            )
            return

        ip_address = self.ip_entry.get().strip()

        if not ip_address:
            self.status_label.config(
                text="ENTER ESP32 IP ADDRESS",
                fg=self.RED
            )
            return

        self.reader = WirelessHashReader(ip_address)

        if self.reader.connect():
            self.connection_label.config(
                text="CONNECTING...",
                fg=self.BLUE
            )

            self.status_label.config(
                text="WAITING FOR WIRELESS HASH",
                fg=self.BLUE
            )

            self.history.insert(
                tk.END,
                f"WIRELESS CONNECTION STARTED: {ip_address}"
            )

            self.connect_button.config(state="disabled")

        else:
            self.reader = None
            self.connection_label.config(
                text="CONNECTION FAILED",
                fg=self.RED
            )

    def check_serial_data(self):
        if self.reader is not None:
            while True:
                data = self.reader.get_data()

                if data is None:
                    break

                event, value = data

                if event == "HASH":
                    result = compare_hashes(
                        value,
                        self.trusted_hash
                    )
                    print("DEBUG RECEIVED:", repr(value))
                    print("DEBUG TRUSTED:", repr(self.trusted_hash))
                    print("DEBUG LENGTHS:", len(value), len(self.trusted_hash))
                    print("DEBUG EQUAL:", value.strip().upper() == self.trusted_hash.strip().upper())
                    received_clean = value.strip().upper()
                    trusted_clean = self.trusted_hash.strip().upper()

                    print(
                        "MISMATCHES:",
                        [
                            (i, a, b)
                            for i, (a, b) in enumerate(zip(received_clean, trusted_clean))
                            if a != b
                        ]
                    )
                    print("DEBUG RESULT:", result)
                    self.connection_label.config(
                        text="CONNECTED (WI-FI)",
                        fg=self.GREEN
                    )
                    self.received_label.config(text=value)

                    if result == "VERIFIED":
                        self.status_label.config(
                            text="INTEGRITY VERIFIED",
                            fg=self.GREEN
                        )
                    elif result == "TAMPERED":
                        self.status_label.config(
                            text="TAMPERING DETECTED",
                            fg=self.RED
                        )
                    else:
                        self.status_label.config(
                            text="INVALID HASH FORMAT",
                            fg=self.AMBER
                        )

                    self.history.insert(tk.END, f"{result}: {value}")
                    self.history.see(tk.END)

                elif event == "ERROR":
                    self.status_label.config(
                        text="SERIAL CONNECTION ERROR",
                        fg=self.RED
                    )

                    self.connection_label.config(
                        text="DISCONNECTED",
                        fg=self.RED
                    )

                    self.history.insert(
                        tk.END,
                        f"SERIAL ERROR: {value}"
                    )
                    self.history.see(tk.END)
                    self.reader.disconnect()
                    self.reader = None
                    self.connect_button.config(state="normal")
                    break

        self.root.after(100, self.check_serial_data)

    def close_dashboard(self):
        if self.reader is not None:
            self.reader.disconnect()

        self.root.destroy()


if __name__ == "__main__":
    window = tk.Tk()
    app = IntegrityDashboard(window)
    window.mainloop()