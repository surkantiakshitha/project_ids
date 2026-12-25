# core/parser.py — Packet Field Extractor

from scapy.all import IP, TCP, UDP, ICMP, DNS, Raw, Ether
from dataclasses import dataclass, field
from typing import Optional
import time


@dataclass
class ParsedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str           # TCP / UDP / ICMP / OTHER
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    # MAC addresses (Layer 2 — only meaningful for LAN traffic)
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None

    # TCP flags
    tcp_flags: Optional[str] = None
    is_syn: bool = False
    is_ack: bool = False
    is_fin: bool = False
    is_rst: bool = False

    # ICMP
    icmp_type: Optional[int] = None

    # DNS
    dns_query: Optional[str] = None
    dns_subdomain_length: int = 0

    # Payload
    payload: bytes = field(default_factory=bytes)
    payload_size: int = 0


def parse_packet(pkt) -> Optional[ParsedPacket]:
    """
    Extract structured fields from a raw Scapy packet.
    Returns None if not an IP packet.
    """
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    p = ParsedPacket(
        timestamp=time.time(),
        src_ip=ip.src,
        dst_ip=ip.dst,
        protocol="OTHER",
    )

    # ── MAC (Ethernet Layer) ──────────────────────────
    # Only available when Scapy captures the Ethernet frame.
    # For LAN IPs: real sender MAC.
    # For internet IPs: your router's MAC (L2 limit).
    if pkt.haslayer(Ether):
        p.src_mac = pkt[Ether].src.upper()
        p.dst_mac = pkt[Ether].dst.upper()

    # ── TCP ──────────────────────────────────────────
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        p.protocol = "TCP"
        p.src_port = tcp.sport
        p.dst_port = tcp.dport
        p.tcp_flags = str(tcp.flags)
        p.is_syn = "S" in str(tcp.flags) and "A" not in str(tcp.flags)
        p.is_ack = "A" in str(tcp.flags)
        p.is_fin = "F" in str(tcp.flags)
        p.is_rst = "R" in str(tcp.flags)

    # ── UDP ──────────────────────────────────────────
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        p.protocol = "UDP"
        p.src_port = udp.sport
        p.dst_port = udp.dport

    # ── ICMP ─────────────────────────────────────────
    elif pkt.haslayer(ICMP):
        p.protocol = "ICMP"
        p.icmp_type = pkt[ICMP].type

    # ── DNS (over UDP/53) ────────────────────────────
    if pkt.haslayer(DNS):
        try:
            qname = pkt[DNS].qd.qname.decode(errors="ignore").rstrip(".")
            p.dns_query = qname
            parts = qname.split(".")
            if len(parts) > 2:
                subdomain = ".".join(parts[:-2])
                p.dns_subdomain_length = len(subdomain)
        except Exception:
            pass

    # ── Raw Payload ──────────────────────────────────
    if pkt.haslayer(Raw):
        p.payload = bytes(pkt[Raw].load)
        p.payload_size = len(p.payload)

    return p
