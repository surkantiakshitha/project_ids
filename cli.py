#!/usr/bin/env python3
# cli.py — Terminal Live Monitor

import sys
import time
import threading
import argparse
import os

# Ensure project root on path
sys.path.insert(0, os.path.dirname(__file__))

from core.engine import RuleEngine
from core.alerts import AlertManager
from core.sniffer import PacketSniffer
from logger import AlertLogger
import config

BANNER = r"""
  _   _      _    ____                     _   ___ ____  ____
 | \ | | ___| |_ / ___|_   _  __ _ _ __ __| | |_ _|  _ \/ ___|
 |  \| |/ _ \ __| |  _| | | |/ _` | '__/ _` |  | || | | \___ \
 | |\  |  __/ |_| |_| | |_| | (_| | | | (_| |  | || |_| |___) |
 |_| \_|\___|\__|\____|\__,_|\__,_|_|  \__,_| |___|____/|____/

              Intrusion Detection System  v1.0
"""


def status_ticker(engine, alert_mgr, stop_event):
    """Prints a live status line every 5 seconds."""
    while not stop_event.is_set():
        time.sleep(5)
        print(
            f"\n\033[90m── STATUS  "
            f"packets={engine.packets_processed():,}  "
            f"alerts={alert_mgr.total()}  "
            f"active_ips={len(engine.active_ips())} ──\033[0m"
        )


def main():
    parser = argparse.ArgumentParser(description="NetGuard IDS — CLI Mode")
    parser.add_argument("--iface", "-i", default=None, help="Network interface (default: auto)")
    parser.add_argument("--no-log", action="store_true", help="Disable file logging")
    args = parser.parse_args()

    print(BANNER)
    print(f"  Interface : {args.iface or 'auto-detect'}")
    print(f"  Logging   : {'disabled' if args.no_log else config.LOG_FILE}")
    print(f"  Filter    : {config.PACKET_FILTER}")
    print()
    print("  Press Ctrl+C to stop.\n")
    print("─" * 60)

    # ── Setup ────────────────────────────────────────────────
    alert_mgr = AlertManager()
    alert_mgr.register_callback(alert_mgr.cli_printer)

    if not args.no_log:
        logger = AlertLogger()
        alert_mgr.register_callback(logger.log)

    engine = RuleEngine(alert_mgr)
    sniffer = PacketSniffer(engine, interface=args.iface)

    stop_event = threading.Event()
    ticker = threading.Thread(
        target=status_ticker, args=(engine, alert_mgr, stop_event), daemon=True
    )
    ticker.start()

    # ── Run ──────────────────────────────────────────────────
    try:
        print("[*] Starting packet capture…\n")
        sniffer.start(blocking=True)
    except PermissionError:
        print("\n[!] Permission denied — run as root (sudo python3 cli.py)")
        sys.exit(1)
    except KeyboardInterrupt:
        stop_event.set()
        print(f"\n\n[*] Stopped. Total alerts: {alert_mgr.total()}")


if __name__ == "__main__":
    main()
