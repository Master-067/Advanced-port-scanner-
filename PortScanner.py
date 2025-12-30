import socket
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from scapy.all import IP, TCP, sr1
    SCAPY = True
except Exception:
    SCAPY = False

DEFAULT_TIMEOUT = 1.0
MAX_WORKERS = 60

SERVICE_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 80: "http", 110: "pop3", 143: "imap",
    443: "https", 3306: "mysql", 3389: "rdp",
}


class PortScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Professional Port Scanner")
        self.root.geometry("820x560")

        self.stop_event = threading.Event()
        self.log_queue = []

        self._build_ui()
        self._process_log_queue()

    def _build_ui(self):
        frame = ttk.Frame(self.root, padding=10)
        frame.pack(fill="x")

        ttk.Label(frame, text="Target").grid(row=0, column=0, sticky="w")
        self.target_entry = ttk.Entry(frame, width=30)
        self.target_entry.grid(row=0, column=1, padx=5)

        ttk.Label(frame, text="Ports").grid(row=1, column=0, sticky="w")
        self.start_port = ttk.Entry(frame, width=8)
        self.start_port.grid(row=1, column=1, sticky="w")
        ttk.Label(frame, text="to").grid(row=1, column=2)
        self.end_port = ttk.Entry(frame, width=8)
        self.end_port.grid(row=1, column=3, sticky="w")

        self.scan_mode = tk.StringVar(value="connect")
        ttk.Radiobutton(frame, text="TCP Connect",
                        variable=self.scan_mode, value="connect").grid(row=0, column=4, padx=10)
        ttk.Radiobutton(frame, text="SYN Scan (root)",
                        variable=self.scan_mode, value="syn").grid(row=1, column=4, padx=10)

        ttk.Button(frame, text="Start Scan",
                   command=self.start_scan).grid(row=2, column=4, pady=5)

        self.progress = ttk.Progressbar(self.root)
        self.progress.pack(fill="x", padx=10, pady=5)

        self.output = tk.Text(
            self.root,
            bg="#0d0d0d",
            fg="#00ff9c",
            insertbackground="white"
        )
        self.output.pack(fill="both", expand=True, padx=10, pady=5)

    def _process_log_queue(self):
        if self.log_queue:
            msg = self.log_queue.pop(0)
            self.output.insert("end", msg + "\n")
            self.output.see("end")
        self.root.after(100, self._process_log_queue)

    def log(self, text):
        self.log_queue.append(text)

    def start_scan(self):
        try:
            target = self.target_entry.get().strip()
            p1 = int(self.start_port.get())
            p2 = int(self.end_port.get())
            if not target or not (1 <= p1 <= p2 <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid Input", "Check target and port range")
            return

        try:
            ip = socket.gethostbyname(target)
        except socket.gaierror:
            messagebox.showerror("Error", "Host resolution failed")
            return

        if self.scan_mode.get() == "syn" and not SCAPY:
            messagebox.showerror("Error", "Scapy unavailable or no root access")
            return

        self.output.delete("1.0", "end")
        self.progress.config(maximum=p2 - p1 + 1, value=0)

        self.log(f"Target: {target} ({ip})")
        self.log(f"Mode: {self.scan_mode.get().upper()}")
        self.log(f"Ports: {p1}-{p2}\n")

        threading.Thread(
            target=self._scan_worker,
            args=(ip, p1, p2),
            daemon=True
        ).start()

    def _scan_worker(self, ip, start, end):
        start_time = time.time()
        scanned = 0

        if self.scan_mode.get() == "connect":
            with ThreadPoolExecutor(MAX_WORKERS) as executor:
                futures = {
                    executor.submit(self._connect_scan, ip, port): port
                    for port in range(start, end + 1)
                }
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        self.log(result)
                    scanned += 1
                    self.root.after(0, self.progress.step, 1)
        else:
            for port in range(start, end + 1):
                result = self._syn_scan(ip, port)
                if result:
                    self.log(result)
                scanned += 1
                self.root.after(0, self.progress.step, 1)

        duration = time.time() - start_time
        self.log(f"\nScan completed in {duration:.2f} seconds")

    def _connect_scan(self, ip, port):
        try:
            with socket.create_connection((ip, port), timeout=DEFAULT_TIMEOUT) as s:
                banner = self._grab_banner(s)
                service = SERVICE_MAP.get(port, "")
                info = banner or service
                info = f" ({info})" if info else ""
                return f"[+] OPEN {port}{info}"
        except ConnectionRefusedError:
            return f"[-] CLOSED {port}"
        except socket.timeout:
            return f"[?] FILTERED {port}"
        except Exception:
            return None

    def _grab_banner(self, sock):
        try:
            sock.settimeout(1)
            data = sock.recv(1024).decode(errors="ignore").strip()
            return data[:60] if data else None
        except Exception:
            return None

    def _syn_scan(self, ip, port):
        pkt = IP(dst=ip) / TCP(dport=port, flags="S")
        resp = sr1(pkt, timeout=DEFAULT_TIMEOUT, verbose=0)

        if not resp:
            return f"[?] FILTERED {port}"

        if resp.haslayer(TCP):
            flags = resp[TCP].flags
            if flags == 0x12:  # SYN-ACK
                rst = IP(dst=ip) / TCP(dport=port, flags="R")
                sr1(rst, timeout=0, verbose=0)
                svc = SERVICE_MAP.get(port, "")
                svc = f" ({svc})" if svc else ""
                return f"[+] OPEN {port}{svc}"
            elif flags == 0x14:
                return f"[-] CLOSED {port}"

        return None


if __name__ == "__main__":
    root = tk.Tk()
    PortScannerApp(root)
    root.mainloop()
              
