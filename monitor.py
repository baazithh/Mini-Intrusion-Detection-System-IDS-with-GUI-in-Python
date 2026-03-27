"""
monitor.py — Log Monitor & Simulator
======================================
This module is responsible for reading log data and feeding
parsed entries to the detector.

Two modes are supported:
  1. FILE mode   – reads lines from a real or sample log file.
  2. SIMULATE mode – generates synthetic log events in real-time
                     to demonstrate the IDS without needing a live system.

Each parsed entry is a dict:
  {
    "timestamp": datetime | None,
    "level":     str,          # INFO / WARNING / ERROR
    "message":   str,
    "ip":        str,
    "user":      str,
    "raw":       str,          # original log line
  }
"""

import re
import time
import random
import threading
from datetime import datetime
from detector import IntrusionDetector

# Regex to parse the sample_logs.txt format:
# 2024-01-15 08:00:01 INFO Login successful for user admin from IP 192.168.1.10
LOG_PATTERN = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<level>\w+)\s+"
    r"(?P<message>.+)"
)

IP_PATTERN   = re.compile(r"IP\s+([\d.]+)")
USER_PATTERN = re.compile(r"user\s+(\w+)")


# ──────────────────────────────────────────────
# Simulated event templates for SIMULATE mode
# ──────────────────────────────────────────────
SIMULATE_EVENTS = [
    ("WARNING",  "Failed login attempt for user admin from IP {ip}"),
    ("WARNING",  "Failed login attempt for user root from IP {ip}"),
    ("INFO",     "Login successful for user {user} from IP {ip}"),
    ("INFO",     "User {user} accessed /dashboard from IP {ip}"),
    ("ERROR",    "Port scan detected from IP {ip}"),
    ("ERROR",    "Unauthorized access attempt to /admin from IP {ip}"),
    ("WARNING",  "Failed login attempt for user {user} from IP {ip}"),
    ("INFO",     "System health check passed"),
]

SAMPLE_IPS   = ["192.168.1.55", "10.0.0.5", "203.0.113.7",
                "172.16.5.99",  "45.33.32.156", "198.51.100.5",
                "10.10.10.1",   "192.168.1.77"]
SAMPLE_USERS = ["admin", "root", "john", "alice", "bob", "guest"]


def _parse_line(line: str) -> dict:
    """Parse a single log line into a structured entry dict."""
    line = line.strip()
    if not line:
        return {}

    m = LOG_PATTERN.match(line)
    if not m:
        return {"raw": line, "timestamp": None, "level": "INFO",
                "message": line, "ip": "", "user": ""}

    ts_str  = m.group("ts")
    level   = m.group("level")
    message = m.group("message")

    try:
        timestamp = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        timestamp = None

    ip_match   = IP_PATTERN.search(message)
    user_match = USER_PATTERN.search(message)

    return {
        "timestamp": timestamp,
        "level":     level,
        "message":   message,
        "ip":        ip_match.group(1)   if ip_match   else "",
        "user":      user_match.group(1) if user_match else "",
        "raw":       line,
    }


class LogMonitor:
    """
    Reads log entries (from file or simulation) and delegates
    detection to IntrusionDetector.

    Parameters
    ----------
    log_file     : str  – path to log file (used in FILE mode)
    simulate     : bool – if True, generate synthetic events
    interval     : float – seconds between events in SIMULATE mode
    on_entry     : callable(entry_dict) – called for every log line
    on_alert     : callable(rule, message, severity) – called on alert
    on_status    : callable(str) – status / info messages for UI
    """

    def __init__(self, log_file="sample_logs.txt", simulate=False,
                 interval=0.8, on_entry=None, on_alert=None, on_status=None):
        self.log_file  = log_file
        self.simulate  = simulate
        self.interval  = interval
        self.on_entry  = on_entry
        self.on_alert  = on_alert
        self.on_status = on_status

        self._running = False
        self._thread  = None
        self._detector = IntrusionDetector(alert_callback=on_alert)

    # ── Public control ─────────────────────────

    def start(self):
        """Begin monitoring in a background thread."""
        if self._running:
            return
        self._running = True
        self._detector.reset()
        target = self._simulate_loop if self.simulate else self._file_loop
        self._thread = threading.Thread(target=target, daemon=True)
        self._thread.start()

    def stop(self):
        """Signal the background thread to stop."""
        self._running = False

    def is_running(self):
        return self._running

    # ── File mode ──────────────────────────────

    def _file_loop(self):
        """Read the log file line by line, processing each entry."""
        self._emit_status(f"Reading log file: {self.log_file}")
        try:
            with open(self.log_file, "r") as fh:
                for line in fh:
                    if not self._running:
                        break
                    entry = _parse_line(line)
                    if entry:
                        self._process(entry)
                    time.sleep(self.interval)
        except FileNotFoundError:
            self._emit_status(f"ERROR: Log file '{self.log_file}' not found.")
        finally:
            self._running = False
            self._emit_status("Monitoring finished.")

    # ── Simulate mode ──────────────────────────

    def _simulate_loop(self):
        """Generate synthetic log events indefinitely until stopped."""
        self._emit_status("Simulation mode active — generating events…")
        now = datetime.now()
        while self._running:
            # Pick a random IP; bias toward a few IPs to trigger alerts
            ip   = random.choices(SAMPLE_IPS, weights=[3,1,2,1,1,2,2,3])[0]
            user = random.choice(SAMPLE_USERS)
            level, tmpl = random.choice(SIMULATE_EVENTS)
            message = tmpl.format(ip=ip, user=user)
            entry = {
                "timestamp": datetime.now(),
                "level":     level,
                "message":   message,
                "ip":        ip,
                "user":      user,
                "raw":       f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {level} {message}",
            }
            self._process(entry)
            time.sleep(self.interval)
        self._emit_status("Simulation stopped.")

    # ── Internal helpers ───────────────────────

    def _process(self, entry: dict):
        """Pass entry to the UI callback and the detector."""
        if self.on_entry:
            self.on_entry(entry)
        self._detector.process_entry(entry)

    def _emit_status(self, msg: str):
        if self.on_status:
            self.on_status(msg)
