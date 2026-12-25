# NetGuard IDS

A real-time Python Network Intrusion Detection System with CLI monitoring and a live web dashboard.

---

## Features

| Detection | Method | Threshold |
|-----------|--------|-----------|
| Port Scan | Anomaly (unique ports/IP/window) | >15 ports in 10s |
| SYN Flood | Anomaly (SYN count/IP/window) | >50 SYN in 10s |
| ICMP Flood | Anomaly (ICMP count/IP/window) | >30 ICMP in 5s |
| Connection Rate | Anomaly (connections/IP/sec) | >100 conns in 1s |
| DNS Tunneling | Anomaly (subdomain length) | subdomain >50 chars |
| DNS Flood | Anomaly (query rate) | >20 queries in 5s |
| SQL Injection | Signature (payload pattern) | `' OR 1=1`, `UNION SELECT`, … |
| XSS | Signature (payload pattern) | `<script>`, `onerror=`, … |
| Path Traversal | Signature (payload pattern) | `../etc/passwd`, … |

---

## Project Structure

```
netguard_ids/
├── core/
│   ├── sniffer.py      # Scapy packet capture
│   ├── parser.py       # Extracts IP, ports, flags, DNS, payload
│   ├── engine.py       # Orchestrates detection pipeline
│   ├── anomaly.py      # Behavior-based detection rules
│   ├── signature.py    # Payload pattern matching
│   └── alerts.py       # Alert formatting, dispatch, CLI output
├── dashboard/
│   ├── server.py       # Flask + SocketIO server
│   └── templates/
│       └── dashboard.html
├── cli.py              # CLI-only mode
├── main.py             # Full stack (CLI + Dashboard)
├── logger.py           # JSON + CSV logging
├── config.py           # All thresholds and settings
└── requirements.txt
```

---

## Setup

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run (requires root for raw packet capture)
sudo python3 main.py

# Options
sudo python3 main.py --iface eth0           # specific interface
sudo python3 main.py --port 8080            # custom dashboard port
sudo python3 main.py --no-dashboard         # CLI only
sudo python3 main.py --no-log               # no file logging

# CLI-only mode
sudo python3 cli.py --iface eth0
```

---

## Dashboard

Open `http://localhost:5000` after starting `main.py`.

Real-time displays:
- Live alert feed (filterable by severity / attack type)
- Per-type attack counters
- Severity distribution bars
- Active IP list
- Packet capture stats

---

## Logs

All alerts are saved to:
- `logs/alerts.json` — one JSON object per line (JSONL)
- `logs/alerts.csv`  — spreadsheet-friendly

```json
{
  "id": "a3f2c1b0",
  "timestamp": 1717123456.78,
  "timestamp_str": "14:22:36",
  "type": "PORT_SCAN",
  "src_ip": "192.168.1.5",
  "dst_ip": "192.168.1.1",
  "severity": "HIGH",
  "details": {
    "unique_ports": [22, 80, 443, 8080],
    "count": 4,
    "window_sec": 10
  }
}
```

---

## Tuning Thresholds

Edit `config.py` to adjust any detection threshold:

```python
PORT_SCAN = {
    "unique_ports_threshold": 15,   # lower = more sensitive
    "time_window": 10,
    "severity": "HIGH",
}
```

---

## Testing

```bash
# Simulate port scan (in another terminal)
nmap -sS 127.0.0.1

# Simulate ICMP flood
ping -f 127.0.0.1

# Simulate SYN flood (hping3)
sudo hping3 -S --flood -V 127.0.0.1
```

---

## Tech Stack

- **Scapy** — packet capture and parsing
- **Flask + Flask-SocketIO** — web dashboard + real-time push
- **Python stdlib** — `collections`, `threading`, `json`, `csv`, `dataclasses`

---

## Notes

- Raw packet capture requires **root/administrator** privileges.
- The system only detects what is visible in plaintext traffic. Encrypted traffic (TLS/HTTPS) payload signatures will not fire.
- Designed for educational and lab use.
