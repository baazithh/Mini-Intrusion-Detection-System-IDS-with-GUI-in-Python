

from collections import defaultdict
from datetime import datetime, timedelta

# ──────────────────────────────────────────────
# Configurable thresholds
# ──────────────────────────────────────────────
FAILED_LOGIN_THRESHOLD = 3        # alerts after N failed logins from same IP
RAPID_ACCESS_THRESHOLD = 10       # alerts after N accesses from same IP within window
RAPID_ACCESS_WINDOW_SECONDS = 60  # time window (seconds) for rapid-access rule
UNAUTHORIZED_THRESHOLD = 2        # alerts after N unauthorized attempts


class IntrusionDetector:
    

    def __init__(self, alert_callback=None):
        """
        Parameters
        ----------
        alert_callback : callable, optional
            Function called with (rule_name, message, severity) when an alert fires.
        """
        self.alert_callback = alert_callback

        # Counters keyed by IP address
        self._failed_logins   = defaultdict(int)          # IP -> count
        self._access_times    = defaultdict(list)         # IP -> [datetime, ...]
        self._unauthorized    = defaultdict(int)          # IP -> count

        # Track which IPs have already been alerted (avoids duplicate alerts)
        self._alerted_brute   = set()
        self._alerted_rapid   = set()
        self._alerted_unauth  = set()

    # ──────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────

    def reset(self):
        """Clear all internal state (call before a fresh scan)."""
        self._failed_logins.clear()
        self._access_times.clear()
        self._unauthorized.clear()
        self._alerted_brute.clear()
        self._alerted_rapid.clear()
        self._alerted_unauth.clear()

    def process_entry(self, entry: dict) -> list:
        """
        Analyse a single parsed log entry and return a list of alert dicts.

        Parameters
        ----------
        entry : dict with keys:
            timestamp (datetime), level (str), message (str), ip (str), user (str)

        Returns
        -------
        list of alert dicts  [{"rule", "message", "severity", "ip", "timestamp"}, ...]
        """
        alerts = []
        ip        = entry.get("ip", "")
        level     = entry.get("level", "").upper()
        message   = entry.get("message", "").lower()
        timestamp = entry.get("timestamp")

        # ── Rule 1: Brute-force / failed login ──
        if "failed login" in message:
            self._failed_logins[ip] += 1
            count = self._failed_logins[ip]
            if count >= FAILED_LOGIN_THRESHOLD and ip not in self._alerted_brute:
                self._alerted_brute.add(ip)
                alert = self._make_alert(
                    rule="Brute Force Detected",
                    message=(
                        f"IP {ip} has {count} failed login attempts "
                        f"(threshold: {FAILED_LOGIN_THRESHOLD})"
                    ),
                    severity="HIGH",
                    ip=ip,
                    timestamp=timestamp,
                )
                alerts.append(alert)
                self._fire(alert)

        # ── Rule 2: Rapid / flood access ──
        if ip and timestamp:
            times = self._access_times[ip]
            times.append(timestamp)
            # Keep only events within the time window
            cutoff = timestamp - timedelta(seconds=RAPID_ACCESS_WINDOW_SECONDS)
            self._access_times[ip] = [t for t in times if t >= cutoff]
            count = len(self._access_times[ip])
            if count >= RAPID_ACCESS_THRESHOLD and ip not in self._alerted_rapid:
                self._alerted_rapid.add(ip)
                alert = self._make_alert(
                    rule="Rapid Access / Flood",
                    message=(
                        f"IP {ip} made {count} requests within "
                        f"{RAPID_ACCESS_WINDOW_SECONDS}s "
                        f"(threshold: {RAPID_ACCESS_THRESHOLD})"
                    ),
                    severity="MEDIUM",
                    ip=ip,
                    timestamp=timestamp,
                )
                alerts.append(alert)
                self._fire(alert)

        # ── Rule 3: Port scan ──
        if "port scan" in message:
            alert = self._make_alert(
                rule="Port Scan Detected",
                message=f"Port scan event logged from IP {ip}",
                severity="HIGH",
                ip=ip,
                timestamp=timestamp,
            )
            alerts.append(alert)
            self._fire(alert)

        # ── Rule 4: Unauthorized access ──
        if "unauthorized" in message:
            self._unauthorized[ip] += 1
            count = self._unauthorized[ip]
            if count >= UNAUTHORIZED_THRESHOLD and ip not in self._alerted_unauth:
                self._alerted_unauth.add(ip)
                alert = self._make_alert(
                    rule="Unauthorized Access",
                    message=(
                        f"IP {ip} made {count} unauthorized access attempts "
                        f"(threshold: {UNAUTHORIZED_THRESHOLD})"
                    ),
                    severity="CRITICAL",
                    ip=ip,
                    timestamp=timestamp,
                )
                alerts.append(alert)
                self._fire(alert)

        return alerts

    # ──────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────

    def _make_alert(self, rule, message, severity, ip, timestamp):
        """Build a standardised alert dictionary."""
        ts_str = timestamp.strftime("%Y-%m-%d %H:%M:%S") if timestamp else "N/A"
        return {
            "rule":      rule,
            "message":   message,
            "severity":  severity,
            "ip":        ip,
            "timestamp": ts_str,
        }

    def _fire(self, alert):
        """Invoke the registered callback if one was supplied."""
        if self.alert_callback:
            self.alert_callback(
                alert["rule"],
                alert["message"],
                alert["severity"],
            )
