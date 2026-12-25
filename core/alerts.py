# core/alerts.py — Alert Manager

import time
import uuid
from collections import deque
from typing import Callable
import config


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SEVERITY_COLOR = {
    "CRITICAL": "\033[91m",   # bright red
    "HIGH":     "\033[31m",   # red
    "MEDIUM":   "\033[33m",   # yellow
    "LOW":      "\033[34m",   # blue
    "INFO":     "\033[37m",   # gray
}
RESET = "\033[0m"
BOLD = "\033[1m"


class AlertManager:
    """
    Central alert bus.
    - Stores alerts in a bounded in-memory queue.
    - Dispatches to registered callbacks (CLI printer, SocketIO, logger).
    - Tracks per-type counters for the dashboard.
    """

    def __init__(self):
        self._alerts: deque = deque(maxlen=config.MAX_ALERTS_DISPLAY)
        self._callbacks: list[Callable] = []
        self._counters: dict[str, int] = {}
        self._total = 0

    # ── Registration ─────────────────────────────────

    def register_callback(self, fn: Callable):
        """Register a function to call on every new alert."""
        self._callbacks.append(fn)

    # ── Core dispatch ────────────────────────────────

    def dispatch(self, raw: dict):
        """Format a raw detection dict into a full alert and dispatch it."""
        alert = self._format(raw)
        self._alerts.appendleft(alert)
        self._counters[alert["type"]] = self._counters.get(alert["type"], 0) + 1
        self._total += 1

        for fn in self._callbacks:
            try:
                fn(alert)
            except Exception as e:
                print(f"[AlertManager] Callback error: {e}")

    def _format(self, raw: dict) -> dict:
        return {
            "id": str(uuid.uuid4())[:8],
            "timestamp": time.time(),
            "timestamp_str": time.strftime("%H:%M:%S"),
            "type": raw.get("type", "UNKNOWN"),
            "src_ip": raw.get("src_ip", "?"),
            "dst_ip": raw.get("dst_ip", "?"),
            "severity": raw.get("severity", "MEDIUM"),
            "details": raw.get("details", {}),
        }

    # ── Accessors ────────────────────────────────────

    def recent(self, n: int = 50) -> list[dict]:
        return list(self._alerts)[:n]

    def counters(self) -> dict:
        return dict(self._counters)

    def total(self) -> int:
        return self._total

    # ── CLI Printer (built-in callback) ──────────────

    def cli_printer(self, alert: dict):
        sev = alert["severity"]
        color = SEVERITY_COLOR.get(sev, "")
        details_str = "  ".join(
            f"{k}: {v}" for k, v in alert["details"].items()
        )
        print(
            f"\n{color}{BOLD}"
            f"[{alert['timestamp_str']}] ⚠  {alert['type']}  [{sev}]{RESET}\n"
            f"  {BOLD}SRC:{RESET} {alert['src_ip']}  →  "
            f"{BOLD}DST:{RESET} {alert['dst_ip']}\n"
            f"  {details_str}"
        )
