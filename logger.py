# logger.py — JSON + CSV Alert Logger

import json
import csv
import os
import time
import config


class AlertLogger:
    """
    Persists alerts to disk in JSON (append) and CSV formats.
    """

    def __init__(self):
        os.makedirs(config.LOG_DIR, exist_ok=True)
        self._init_csv()

    def _init_csv(self):
        if not os.path.exists(config.CSV_FILE):
            with open(config.CSV_FILE, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([
                    "id", "timestamp", "type", "severity",
                    "src_ip", "dst_ip", "details"
                ])

    def log(self, alert: dict):
        self._log_json(alert)
        self._log_csv(alert)

    def _log_json(self, alert: dict):
        entry = {**alert, "timestamp": alert["timestamp"]}
        with open(config.LOG_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def _log_csv(self, alert: dict):
        with open(config.CSV_FILE, "a", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                alert["id"],
                alert["timestamp_str"],
                alert["type"],
                alert["severity"],
                alert["src_ip"],
                alert["dst_ip"],
                json.dumps(alert["details"]),
            ])

    def load_recent(self, n: int = 100) -> list[dict]:
        """Read last n alerts from JSON log."""
        if not os.path.exists(config.LOG_FILE):
            return []
        with open(config.LOG_FILE) as f:
            lines = f.readlines()
        entries = []
        for line in reversed(lines[-n:]):
            try:
                entries.append(json.loads(line.strip()))
            except Exception:
                pass
        return entries
