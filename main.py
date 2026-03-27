"""
main.py — Mini Intrusion Detection System (IDS)
================================================
Entry point for the application.  All UI code lives here.

Layout
------
  ┌─────────────────────────────────────────────────────┐
  │                    TITLE BAR                        │
  ├──────────────┬──────────────────────────────────────┤
  │  Controls    │                                      │
  │  (left)      │     Log Feed  (top-right)            │
  │              │                                      │
  │  • Mode      ├──────────────────────────────────────┤
  │  • Start /   │                                      │
  │    Stop      │     Alerts    (bottom-right)         │
  │  • Clear     │                                      │
  │  • Filter    │                                      │
  ├──────────────┴──────────────────────────────────────┤
  │                  Status Bar                         │
  └─────────────────────────────────────────────────────┘
"""

import os
import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
from datetime import datetime
from monitor import LogMonitor

# ──────────────────────────────────────────────
# Colour / font constants (dark-mode palette)
# ──────────────────────────────────────────────
BG_DARK        = "#0d1117"
BG_PANEL       = "#161b22"
BG_WIDGET      = "#21262d"
FG_PRIMARY     = "#c9d1d9"
FG_SECONDARY   = "#8b949e"
ACCENT_BLUE    = "#58a6ff"
ACCENT_GREEN   = "#3fb950"
ACCENT_YELLOW  = "#d29922"
ACCENT_RED     = "#f85149"
ACCENT_PURPLE  = "#bc8cff"
ACCENT_ORANGE  = "#ffa657"

SEVERITY_COLORS = {
    "CRITICAL": ACCENT_RED,
    "HIGH":     ACCENT_ORANGE,
    "MEDIUM":   ACCENT_YELLOW,
    "LOW":      ACCENT_GREEN,
    "INFO":     ACCENT_BLUE,
}

ALERT_FILE = "alerts.log"


# ──────────────────────────────────────────────
# Helper – write alert to disk
# ──────────────────────────────────────────────
def _save_alert(rule: str, message: str, severity: str):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] [{severity}] {rule}: {message}\n"
    with open(ALERT_FILE, "a") as fh:
        fh.write(line)


# ──────────────────────────────────────────────
# Main Application Window
# ──────────────────────────────────────────────
class IDSApp(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("🛡  Mini Intrusion Detection System")
        self.geometry("1100x720")
        self.minsize(900, 600)
        self.configure(bg=BG_DARK)

        # Track monitoring state
        self._monitor: LogMonitor | None = None
        self._running = False

        # Filter variable – shown in the alert pane
        self._filter_var = tk.StringVar(value="ALL")

        # Stored alerts list for re-rendering after filter change
        self._alerts: list[dict] = []

        self._build_ui()
        self._apply_styles()

    # ── UI construction ────────────────────────────────────────────────────

    def _build_ui(self):
        """Construct all widgets."""
        self._build_title_bar()

        # Main content frame
        content = tk.Frame(self, bg=BG_DARK)
        content.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 5))

        self._build_left_panel(content)
        self._build_right_panel(content)
        self._build_status_bar()

    def _build_title_bar(self):
        bar = tk.Frame(self, bg=BG_PANEL, height=55)
        bar.pack(fill=tk.X, padx=0, pady=0)
        bar.pack_propagate(False)

        icon_lbl = tk.Label(bar, text="🛡", font=("Segoe UI Emoji", 22),
                            bg=BG_PANEL, fg=ACCENT_BLUE)
        icon_lbl.pack(side=tk.LEFT, padx=(18, 6), pady=8)

        title_lbl = tk.Label(bar, text="Mini Intrusion Detection System",
                             font=("Helvetica", 17, "bold"),
                             bg=BG_PANEL, fg=FG_PRIMARY)
        title_lbl.pack(side=tk.LEFT, pady=8)

        sub_lbl = tk.Label(bar, text="  |  Real-time log analysis & threat detection",
                           font=("Helvetica", 10),
                           bg=BG_PANEL, fg=FG_SECONDARY)
        sub_lbl.pack(side=tk.LEFT, pady=8)

        # Live clock
        self._clock_lbl = tk.Label(bar, text="", font=("Courier", 10),
                                   bg=BG_PANEL, fg=FG_SECONDARY)
        self._clock_lbl.pack(side=tk.RIGHT, padx=18)
        self._tick_clock()

    def _build_left_panel(self, parent):
        panel = tk.Frame(parent, bg=BG_PANEL, width=230)
        panel.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 8), pady=8)
        panel.pack_propagate(False)

        # ── Section: Mode ──────────────────────────────
        self._section_label(panel, "▶  Monitoring Mode")

        self._mode_var = tk.StringVar(value="simulate")

        modes = [("📂  Read Log File",     "file"),
                 ("🔄  Live Simulation",   "simulate")]
        for text, value in modes:
            rb = tk.Radiobutton(panel, text=text, variable=self._mode_var,
                                value=value, bg=BG_PANEL, fg=FG_PRIMARY,
                                selectcolor=BG_WIDGET,
                                activebackground=BG_PANEL,
                                activeforeground=ACCENT_BLUE,
                                font=("Helvetica", 10))
            rb.pack(anchor=tk.W, padx=16, pady=2)

        # Log file chooser (only active in file mode)
        self._log_path_var = tk.StringVar(value="sample_logs.txt")
        path_frame = tk.Frame(panel, bg=BG_PANEL)
        path_frame.pack(fill=tk.X, padx=12, pady=(4, 12))

        self._path_entry = tk.Entry(path_frame, textvariable=self._log_path_var,
                                   bg=BG_WIDGET, fg=FG_PRIMARY,
                                   insertbackground=FG_PRIMARY,
                                   relief=tk.FLAT, font=("Courier", 9))
        self._path_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)

        browse_btn = tk.Button(path_frame, text="…",
                               bg=BG_WIDGET, fg=FG_PRIMARY,
                               activebackground=ACCENT_BLUE,
                               relief=tk.FLAT, padx=4,
                               command=self._browse_file)
        browse_btn.pack(side=tk.RIGHT)

        # ── Section: Controls ──────────────────────────
        self._section_label(panel, "⚙  Controls")

        self._start_btn = self._make_btn(panel, "▶  Start Monitoring",
                                         ACCENT_GREEN, self._start_monitoring)
        self._start_btn.pack(fill=tk.X, padx=12, pady=4)

        self._stop_btn = self._make_btn(panel, "■  Stop Monitoring",
                                        ACCENT_RED, self._stop_monitoring,
                                        state=tk.DISABLED)
        self._stop_btn.pack(fill=tk.X, padx=12, pady=4)

        clear_btn = self._make_btn(panel, "🗑  Clear All Logs",
                                   ACCENT_YELLOW, self._clear_all)
        clear_btn.pack(fill=tk.X, padx=12, pady=4)

        export_btn = self._make_btn(panel, "💾  Open Alerts File",
                                    ACCENT_PURPLE, self._open_alerts_file)
        export_btn.pack(fill=tk.X, padx=12, pady=4)

        # ── Section: Filter ────────────────────────────
        self._section_label(panel, "🔎  Filter Alerts")

        severities = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
        for sev in severities:
            color = SEVERITY_COLORS.get(sev, FG_PRIMARY)
            rb = tk.Radiobutton(panel, text=sev,
                                variable=self._filter_var, value=sev,
                                bg=BG_PANEL, fg=color,
                                selectcolor=BG_WIDGET,
                                activebackground=BG_PANEL,
                                activeforeground=color,
                                font=("Helvetica", 10, "bold"),
                                command=self._refresh_alerts_pane)
            rb.pack(anchor=tk.W, padx=16, pady=1)

        # ── Section: Stats ─────────────────────────────
        self._section_label(panel, "📊  Stats")
        self._stats_lbl = tk.Label(panel, text="Events:  0\nAlerts:  0",
                                   bg=BG_PANEL, fg=FG_SECONDARY,
                                   font=("Courier", 10), justify=tk.LEFT)
        self._stats_lbl.pack(anchor=tk.W, padx=16, pady=4)
        self._event_count = 0
        self._alert_count = 0

    def _build_right_panel(self, parent):
        right = tk.Frame(parent, bg=BG_DARK)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, pady=8)

        # ── Log Feed ───────────────────────────────────
        log_frame = tk.LabelFrame(right, text="  📋 Log Feed  ",
                                  bg=BG_PANEL, fg=ACCENT_BLUE,
                                  font=("Helvetica", 10, "bold"),
                                  relief=tk.FLAT, bd=1)
        log_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 6))

        self._log_text = scrolledtext.ScrolledText(
            log_frame,
            bg=BG_DARK, fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            font=("Courier", 9),
            relief=tk.FLAT, state=tk.DISABLED,
            wrap=tk.NONE,
        )
        self._log_text.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        # Tag colours for log levels
        for level, color in [("WARNING", ACCENT_YELLOW),
                              ("ERROR",   ACCENT_RED),
                              ("INFO",    ACCENT_GREEN)]:
            self._log_text.tag_config(level, foreground=color)

        # ── Alerts Pane ────────────────────────────────
        alert_frame = tk.LabelFrame(right, text="  🚨 Alerts  ",
                                    bg=BG_PANEL, fg=ACCENT_RED,
                                    font=("Helvetica", 10, "bold"),
                                    relief=tk.FLAT, bd=1)
        alert_frame.pack(fill=tk.BOTH, expand=True)

        self._alert_text = scrolledtext.ScrolledText(
            alert_frame,
            bg=BG_DARK, fg=FG_PRIMARY,
            insertbackground=FG_PRIMARY,
            font=("Courier", 9),
            relief=tk.FLAT, state=tk.DISABLED,
            wrap=tk.WORD,
        )
        self._alert_text.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        for sev, color in SEVERITY_COLORS.items():
            self._alert_text.tag_config(sev, foreground=color, font=("Courier", 9, "bold"))
        self._alert_text.tag_config("ts", foreground=FG_SECONDARY)

    def _build_status_bar(self):
        bar = tk.Frame(self, bg=BG_PANEL, height=26)
        bar.pack(fill=tk.X, side=tk.BOTTOM)
        bar.pack_propagate(False)

        self._status_var = tk.StringVar(value="Ready  —  Press ▶ Start Monitoring to begin.")
        status_lbl = tk.Label(bar, textvariable=self._status_var,
                              bg=BG_PANEL, fg=FG_SECONDARY,
                              font=("Helvetica", 9), anchor=tk.W)
        status_lbl.pack(fill=tk.X, padx=10)

    # ── Widget helpers ─────────────────────────────────────────────────────

    def _section_label(self, parent, text):
        tk.Label(parent, text=text,
                 bg=BG_PANEL, fg=ACCENT_BLUE,
                 font=("Helvetica", 9, "bold")).pack(
            anchor=tk.W, padx=12, pady=(14, 2))
        tk.Frame(parent, bg=BG_WIDGET, height=1).pack(fill=tk.X, padx=12, pady=2)

    def _make_btn(self, parent, text, color, command, state=tk.NORMAL):
        return tk.Button(parent, text=text, command=command,
                         bg=BG_WIDGET, fg=color,
                         activebackground=color, activeforeground=BG_DARK,
                         relief=tk.FLAT, padx=6, pady=6,
                         font=("Helvetica", 10, "bold"),
                         cursor="hand2", state=state)

    def _apply_styles(self):
        """Configure ttk styles to match our dark theme."""
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Vertical.TScrollbar",
                        background=BG_WIDGET, troughcolor=BG_PANEL,
                        arrowcolor=FG_SECONDARY, bordercolor=BG_PANEL)

    # ── Clock ──────────────────────────────────────────────────────────────

    def _tick_clock(self):
        self._clock_lbl.config(text=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.after(1000, self._tick_clock)

    # ── Control callbacks ──────────────────────────────────────────────────

    def _browse_file(self):
        path = filedialog.askopenfilename(
            title="Select log file",
            filetypes=[("Text files", "*.txt *.log"), ("All files", "*.*")]
        )
        if path:
            self._log_path_var.set(path)

    def _start_monitoring(self):
        if self._running:
            return

        simulate = (self._mode_var.get() == "simulate")
        log_file = self._log_path_var.get()

        self._monitor = LogMonitor(
            log_file=log_file,
            simulate=simulate,
            interval=0.6 if simulate else 0.3,
            on_entry=self._on_entry,
            on_alert=self._on_alert,
            on_status=self._on_status,
        )
        self._monitor.start()
        self._running = True
        self._start_btn.config(state=tk.DISABLED)
        self._stop_btn.config(state=tk.NORMAL)
        self._set_status("Monitoring started…")

    def _stop_monitoring(self):
        if self._monitor:
            self._monitor.stop()
        self._running = False
        self._start_btn.config(state=tk.NORMAL)
        self._stop_btn.config(state=tk.DISABLED)
        self._set_status("Monitoring stopped.")

    def _clear_all(self):
        # Clear log feed
        self._log_text.config(state=tk.NORMAL)
        self._log_text.delete("1.0", tk.END)
        self._log_text.config(state=tk.DISABLED)

        # Clear alerts pane and in-memory list
        self._alerts.clear()
        self._alert_text.config(state=tk.NORMAL)
        self._alert_text.delete("1.0", tk.END)
        self._alert_text.config(state=tk.DISABLED)

        # Reset stats
        self._event_count = 0
        self._alert_count = 0
        self._update_stats()
        self._set_status("Logs cleared.")

    def _open_alerts_file(self):
        path = os.path.abspath(ALERT_FILE)
        if os.path.exists(path):
            os.system(f"xdg-open '{path}' 2>/dev/null || open '{path}' 2>/dev/null || notepad '{path}'")
        else:
            messagebox.showinfo("Alerts File", f"No alerts file found yet.\n({path})")

    # ── Callbacks from monitor (thread-safe via `after`) ──────────────────

    def _on_entry(self, entry: dict):
        """Called from the monitor thread for every log line."""
        self.after(0, self._append_log_entry, entry)

    def _on_alert(self, rule: str, message: str, severity: str):
        """Called from the monitor thread when an alert fires."""
        alert = {
            "rule":      rule,
            "message":   message,
            "severity":  severity,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        _save_alert(rule, message, severity)
        self.after(0, self._append_alert, alert)

    def _on_status(self, msg: str):
        """Called from the monitor thread with status messages."""
        self.after(0, self._set_status, msg)

    # ── UI update methods ──────────────────────────────────────────────────

    def _append_log_entry(self, entry: dict):
        """Append one line to the log feed widget."""
        self._event_count += 1
        self._update_stats()

        raw  = entry.get("raw", "")
        level = entry.get("level", "INFO").upper()

        self._log_text.config(state=tk.NORMAL)
        start = self._log_text.index(tk.END)
        self._log_text.insert(tk.END, raw + "\n")
        end = self._log_text.index(tk.END)
        if level in ("WARNING", "ERROR", "INFO"):
            self._log_text.tag_add(level, start, end)
        self._log_text.see(tk.END)
        self._log_text.config(state=tk.DISABLED)

    def _append_alert(self, alert: dict):
        """Store and display one alert."""
        self._alerts.append(alert)
        self._alert_count += 1
        self._update_stats()

        sev = alert["severity"]
        # Only display if matches current filter
        filt = self._filter_var.get()
        if filt != "ALL" and filt != sev:
            return

        self._write_alert_to_pane(alert)

    def _write_alert_to_pane(self, alert: dict):
        """Write a single alert dict to the alerts text widget."""
        sev  = alert["severity"]
        rule = alert["rule"]
        msg  = alert["message"]
        ts   = alert["timestamp"]
        color = SEVERITY_COLORS.get(sev, FG_PRIMARY)

        self._alert_text.config(state=tk.NORMAL)
        # Timestamp
        self._alert_text.insert(tk.END, f"[{ts}]  ", "ts")
        # Severity badge
        self._alert_text.insert(tk.END, f"[{sev}]  ", sev)
        # Rule name
        self._alert_text.insert(tk.END, f"{rule}\n", sev)
        # Message
        self._alert_text.insert(tk.END, f"    ↳ {msg}\n\n")
        self._alert_text.see(tk.END)
        self._alert_text.config(state=tk.DISABLED)

    def _refresh_alerts_pane(self):
        """Re-render the alerts pane according to the current filter."""
        filt = self._filter_var.get()
        self._alert_text.config(state=tk.NORMAL)
        self._alert_text.delete("1.0", tk.END)
        self._alert_text.config(state=tk.DISABLED)

        for alert in self._alerts:
            if filt == "ALL" or alert["severity"] == filt:
                self._write_alert_to_pane(alert)

    def _set_status(self, msg: str):
        self._status_var.set(f"  {msg}")

    def _update_stats(self):
        self._stats_lbl.config(
            text=f"Events:  {self._event_count}\nAlerts:  {self._alert_count}"
        )


# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────
if __name__ == "__main__":
    app = IDSApp()
    app.mainloop()
