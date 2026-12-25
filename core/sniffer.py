# core/sniffer.py — Packet Capture Layer

import threading
from scapy.all import sniff, conf
from core.parser import parse_packet
from core.engine import RuleEngine
import config


class PacketSniffer:
    """
    Captures packets on a network interface using Scapy.
    Passes each packet through the parser and rule engine.
    """

    def __init__(self, engine: RuleEngine, interface: str = None):
        self.engine = engine
        self.interface = interface or config.INTERFACE
        self._stop_event = threading.Event()
        self._thread = None
        self.packet_count = 0

    def _process_packet(self, raw_packet):
        """Called by Scapy for every captured packet."""
        self.packet_count += 1
        parsed = parse_packet(raw_packet)
        if parsed:
            self.engine.process(parsed)

    def start(self, blocking: bool = False):
        """Start packet capture. Non-blocking by default."""
        kwargs = dict(
            prn=self._process_packet,
            filter=config.PACKET_FILTER,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )
        if self.interface:
            kwargs["iface"] = self.interface

        if blocking:
            sniff(**kwargs)
        else:
            self._thread = threading.Thread(target=sniff, kwargs=kwargs, daemon=True)
            self._thread.start()

    def stop(self):
        """Signal the sniffer to stop."""
        self._stop_event.set()

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stats(self) -> dict:
        return {"packets_captured": self.packet_count}
