# config.py — NetGuard IDS Configuration

# ──────────────────────────────────────────────────────────────────
# Detection Thresholds  (tuned to avoid false positives on home LANs)
# ──────────────────────────────────────────────────────────────────

PORT_SCAN = {
    # Tracked per (src_ip → dst_ip) pair, so scanning ONE local host on many
    # ports fires. Normal browsing (hitting many external servers) does NOT
    # fire because we only track scans targeting LOCAL (LAN) IPs.
    "unique_ports_threshold": 15,   # unique dst ports on ONE host in window
    "time_window": 10,              # seconds
    "severity": "HIGH",
}

SYN_FLOOD = {
    # Only counts SYNs going TO a local target.
    # Your browser opening outbound connections to the internet is ignored.
    "packet_threshold": 50,
    "time_window": 10,
    "severity": "HIGH",
}

ICMP_FLOOD = {
    "packet_threshold": 30,
    "time_window": 5,
    "severity": "MEDIUM",
}

CONNECTION_RATE = {
    # ONLY fires when BOTH src AND dst are LAN IPs (RFC1918).
    # Your PC ↔ CDN/internet traffic is completely ignored here —
    # that was the source of the false positive flood.
    "connections_threshold": 100,
    "time_window": 1,
    "severity": "HIGH",
}

DNS_ABUSE = {
    # DNS tunneling: suspiciously long subdomain label
    "subdomain_length_threshold": 50,
    # DNS flood: only fires when querying a LOCAL DNS server (e.g. internal
    # resolver at 192.168.x.x). Queries to 8.8.8.8, 1.1.1.1, etc. are
    # whitelisted in anomaly.py so they never trigger this.
    "query_rate_threshold": 30,
    "time_window": 5,
    "severity": "MEDIUM",
}

# ──────────────────────────────────────────────────────────────────
# Signature Patterns (HTTP/TCP Payload Matching)
# ──────────────────────────────────────────────────────────────────

SIGNATURES = {
    "SQL_INJECTION": {
        "patterns": [
            b"' OR 1=1",
            b"' OR '1'='1",
            b"UNION SELECT",
            b"DROP TABLE",
            b"'; --",
            b"1=1--",
        ],
        "severity": "CRITICAL",
    },
    "XSS": {
        "patterns": [
            b"<script>",
            b"javascript:",
            b"onerror=",
            b"onload=",
        ],
        "severity": "HIGH",
    },
    "PATH_TRAVERSAL": {
        "patterns": [
            b"../etc/passwd",
            b"..\\windows\\system32",
            b"/etc/shadow",
            b"../../../../",
        ],
        "severity": "HIGH",
    },
}

# ──────────────────────────────────────────────────────────────────
# Capture Settings
# ──────────────────────────────────────────────────────────────────

INTERFACE = None        # None = auto-detect; override: "eth0", "Wi-Fi", etc.
PACKET_FILTER = "ip"    # BPF filter string

# ──────────────────────────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────────────────────────

LOG_DIR  = "logs"
LOG_FILE = "logs/alerts.json"
CSV_FILE = "logs/alerts.csv"

# ──────────────────────────────────────────────────────────────────
# Dashboard
# ──────────────────────────────────────────────────────────────────

DASHBOARD_HOST      = "0.0.0.0"
DASHBOARD_PORT      = 5000
MAX_ALERTS_DISPLAY  = 500
