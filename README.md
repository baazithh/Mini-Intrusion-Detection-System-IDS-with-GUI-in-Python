# 🛡 Mini Intrusion Detection System (IDS)

A **Python-based Intrusion Detection System** with a modern dark-mode GUI that monitors simulated or real log files and detects suspicious activity in real time.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Tkinter](https://img.shields.io/badge/GUI-Tkinter-informational)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

---

## 📌 Features

| Feature | Description |
|---|---|
| 🔄 **Live Simulation** | Generates synthetic log events to demo the IDS without real logs |
| 📂 **File Monitor** | Reads any `.txt` / `.log` file line by line |
| 🚨 **Rule-Based Detection** | Brute force, rapid access/flood, port scans, unauthorized access |
| 🎨 **Severity Colours** | CRITICAL → red, HIGH → orange, MEDIUM → yellow, LOW → green |
| 🔎 **Alert Filtering** | Filter alerts by severity in real time |
| 💾 **Persistent Alerts** | All alerts saved to `alerts.log` automatically |
| 📊 **Live Stats** | Event & alert counters update in real time |
| 🕒 **Live Clock** | Always shows current system time in the title bar |

---

## 🗂 Project Structure

```
IDS/
├── main.py          # Entry point – Tkinter GUI application
├── detector.py      # Rule-based intrusion detection logic
├── monitor.py       # Log file reader & event simulator (runs in background thread)
├── sample_logs.txt  # Sample log file with normal and suspicious events
├── alerts.log       # Auto-created – stores all triggered alerts
└── README.md        # This file
```

---

## ⚙️ Installation

### Prerequisites
- Python **3.10** or higher
- Tkinter (bundled with Python on Windows & macOS; Linux may need a package)

```bash
# Ubuntu / Debian
sudo apt install python3-tk

# Fedora
sudo dnf install python3-tkinter
```

### Clone the repository

```bash
git clone https://github.com/your-username/mini-ids.git
cd mini-ids
```

No third-party packages are required — the project uses Python's standard library only.

---

## ▶️ How to Run

```bash
python main.py
```

or explicitly:

```bash
python3 main.py
```

---

## 🖥️ Usage

### Simulation Mode (default)
1. Launch the app with `python main.py`
2. Select **🔄 Live Simulation** in the left panel (default)
3. Click **▶ Start Monitoring**
4. Watch synthetic log events appear in the **Log Feed**
5. Alerts fire automatically in the **Alerts** pane with colour coding
6. Use the severity filter radio buttons to focus on specific threat levels
7. Click **■ Stop Monitoring** when done

### File Mode
1. Select **📂 Read Log File**
2. Type a path or click **…** to browse to a `.txt` / `.log` file
3. Click **▶ Start Monitoring** — the file is replayed line by line

### Clearing & Exporting
- **🗑 Clear All Logs** – wipes the GUI display (does not delete `alerts.log`)
- **💾 Open Alerts File** – opens `alerts.log` in your system text editor

---

## 🔍 Detection Rules

| Rule | Trigger | Severity |
|---|---|---|
| **Brute Force** | ≥ 3 failed login attempts from same IP | 🔴 HIGH |
| **Rapid Access / Flood** | ≥ 10 events from same IP within 60 s | 🟡 MEDIUM |
| **Port Scan** | Any log line containing "port scan" | 🔴 HIGH |
| **Unauthorized Access** | ≥ 2 unauthorized access attempts from same IP | 🔴 CRITICAL |

Thresholds are configurable constants in `detector.py`.

---

## 📋 Example Alert Output (`alerts.log`)

```
[2024-01-15 08:01:45] [HIGH] Brute Force Detected: IP 192.168.1.55 has 5 failed login attempts (threshold: 3)
[2024-01-15 08:05:10] [MEDIUM] Rapid Access / Flood: IP 10.0.0.5 made 11 requests within 60s (threshold: 10)
[2024-01-15 08:16:02] [HIGH] Port Scan Detected: Port scan event logged from IP 45.33.32.156
[2024-01-15 08:40:02] [CRITICAL] Unauthorized Access: IP 198.51.100.5 made 3 unauthorized access attempts (threshold: 2)
```

---

## 🎨 UI Screenshot

```
┌──────────────────────────────────────────────────────────────────────┐
│ 🛡  Mini Intrusion Detection System          2024-01-15  08:45:00    │
├─────────────────┬────────────────────────────────────────────────────┤
│ ▶ Mode          │  📋 Log Feed                                        │
│   ○ Read File   │  2024-01-15 08:01:22 WARNING Failed login attempt  │
│   ● Simulate    │  2024-01-15 08:01:30 WARNING Failed login attempt  │
│                 │  2024-01-15 08:05:01 INFO User john accessed …      │
│ ⚙ Controls     ├────────────────────────────────────────────────────┤
│  [▶ Start]      │  🚨 Alerts                                          │
│  [■ Stop]       │  [08:01:45] [HIGH] Brute Force Detected            │
│  [🗑 Clear]     │    ↳ IP 192.168.1.55 has 5 failed login attempts   │
│  [💾 Open Log]  │  [08:05:10] [MEDIUM] Rapid Access / Flood          │
│                 │    ↳ IP 10.0.0.5 made 11 requests within 60s       │
│ 🔎 Filter       │                                                    │
│  ● ALL          │                                                    │
│  ○ CRITICAL     │                                                    │
│  ○ HIGH         │                                                    │
│ 📊 Stats        │                                                    │
│  Events: 47     │                                                    │
│  Alerts: 4      │                                                    │
├─────────────────┴────────────────────────────────────────────────────┤
│  Monitoring started…                                                 │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 🛠 Technologies Used

| Technology | Purpose |
|---|---|
| **Python 3.10+** | Core language |
| **Tkinter** | GUI framework (standard library) |
| **threading** | Background monitoring thread |
| **collections.defaultdict** | Efficient event counting |
| **re** | Log line parsing (regex) |
| **datetime** | Timestamp handling |

---

## 📄 License

This project is licensed under the **MIT License** — feel free to use, modify, and distribute it.

---

## 🤝 Contributing

Pull requests are welcome! For major changes, please open an issue first to discuss what you would like to change.

---

*Built as a cybersecurity learning project — great for portfolios and GitHub showcases.*
# Mini-Intrusion-Detection-System-IDS-with-GUI-in-Python
