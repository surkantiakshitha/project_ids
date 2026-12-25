#!/usr/bin/env python3
# main.py — NetGuard IDS: Full Stack (CLI + Dashboard)

import sys
import threading
import argparse
import os

sys.path.insert(0, os.path.dirname(__file__))

from core.engine import RuleEngine
from core.alerts import AlertManager
from core.sniffer import PacketSniffer
from logger import AlertLogger
import dashboard.server as dash_server
import config

BANNER = """
╔══════════════════════════════════════════════════╗
║          NetGuard IDS  —  v1.0                   ║
║   Real-Time Network Intrusion Detection System   ║
╚══════════════════════════════════════════════════╝
"""


def main():
    parser = argparse.ArgumentParser(description="NetGuard IDS")
    parser.add_argument("--iface", "-i", default=None, help="Network interface")
    parser.add_argument("--port", "-p", type=int, default=config.DASHBOARD_PORT,
                        help=f"Dashboard port (default: {config.DASHBOARD_PORT})")
    parser.add_argument("--no-dashboard", action="store_true", help="CLI only")
    parser.add_argument("--no-log", action="store_true", help="Disable file logging")
    args = parser.parse_args()

    print(BANNER)

    # ── Core setup ───────────────────────────────────────────
    alert_mgr = AlertManager()
    alert_mgr.register_callback(alert_mgr.cli_printer)

    if not args.no_log:
        logger = AlertLogger()
        alert_mgr.register_callback(logger.log)
        print(f"  [+] Logging to: {config.LOG_FILE}")

    engine = RuleEngine(alert_mgr)

    # ── Dashboard ────────────────────────────────────────────
    if not args.no_dashboard:
        dash_server.inject(engine, alert_mgr)
        alert_mgr.register_callback(dash_server.push_alert)

        dash_thread = threading.Thread(
            target=dash_server.run,
            kwargs={"port": args.port},
            daemon=True
        )
        dash_thread.start()
        print(f"  [+] Dashboard: http://localhost:{args.port}")

    # ── Sniffer ──────────────────────────────────────────────
    sniffer = PacketSniffer(engine, interface=args.iface)
    print(f"  [+] Interface: {args.iface or 'auto-detect'}")
    print(f"  [+] Filter   : {config.PACKET_FILTER}")
    print()
    print("  Press Ctrl+C to stop.\n")
    print("─" * 52)

    try:
        sniffer.start(blocking=True)
    except PermissionError:
        print("\n[!] Permission denied — run with: sudo python3 main.py")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n\n[*] NetGuard stopped. Total alerts: {alert_mgr.total()}")


if __name__ == "__main__":
    main()
