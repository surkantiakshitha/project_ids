# core/anomaly.py — Behavior-Based Anomaly Detection

import time
import ipaddress
from collections import defaultdict
from core.parser import ParsedPacket
import config

# ── Whitelisted IPs — never flagged as attacker ──────────────
WHITELIST = {
    "8.8.8.8",      # Google DNS
    "8.8.4.4",      # Google DNS
    "1.1.1.1",      # Cloudflare DNS
    "1.0.0.1",      # Cloudflare DNS
}

# ── TCP flags that are RESPONSES (not attacks) ───────────────
# nmap scans trigger replies from the victim: RST, RST-ACK, SYN-ACK.
# We must not count those reply packets as a scan in the reverse direction.
RESPONSE_FLAGS = {"RA", "SA", "R", "A", "FA", "PA"}   # RST-ACK, SYN-ACK, RST, ACK…


def _is_local(ip: str) -> bool:
    """True for any RFC1918 / link-local address (LAN device)."""
    try:
        obj = ipaddress.ip_address(ip)
        return obj.is_private or obj.is_link_local
    except ValueError:
        return False


def _origin_label(ip: str) -> str:
    return "🏠 LAN Device" if _is_local(ip) else "🌐 External / Internet"


def _mac_display(src_ip: str, mac: str | None) -> tuple[str, str]:
    """
    Returns (mac_str, note_str).
    Handles VMware/VirtualBox adapters that don't expose Ethernet layer.
    """
    if not mac:
        if _is_local(src_ip):
            return (
                "N/A",
                "MAC unavailable — VMware/VirtualBox virtual adapters "
                "don't expose Ethernet headers to Scapy. "
                "Run on a physical NIC or use ARP to resolve manually."
            )
        return "N/A", "MAC unavailable — external IP, router is last L2 hop"
    if _is_local(src_ip):
        return mac, f"Real device MAC ({mac})"
    return mac, f"Your router's MAC — real attacker MAC hidden beyond LAN"


class AnomalyEngine:
    """
    Behavior-based detection with strict false-positive controls.

    Key rules:
    - PORT_SCAN   : only when dst is LOCAL, only on SYN packets (not RST replies)
    - SYN_FLOOD   : only when dst is LOCAL
    - CONN_RATE   : only when BOTH src AND dst are LOCAL (LAN↔LAN only)
    - DNS_FLOOD   : only when dst is a LOCAL DNS server (not 8.8.8.8)
    - DNS_TUNNEL  : always checked but whitelisted IPs skipped
    """

    def __init__(self):
        self._port_hits: dict[str, list] = defaultdict(list)
        self._syn_hits:  dict[str, list] = defaultdict(list)
        self._icmp_hits: dict[str, list] = defaultdict(list)
        self._conn_hits: dict[str, list] = defaultdict(list)
        self._dns_hits:  dict[str, list] = defaultdict(list)

        # ip → MAC (populated from Ethernet layer when available)
        self._mac_table: dict[str, str] = {}
        # ip → last_seen timestamp (all local IPs, for active_ips())
        self._last_seen: dict[str, float] = {}

    # ── Helpers ──────────────────────────────────────────────

    def _prune(self, lst: list, window: float) -> list:
        cutoff = time.time() - window
        return [t for t in lst if (t[0] if isinstance(t, tuple) else t) >= cutoff]

    def _attacker_block(self, pkt: ParsedPacket) -> dict:
        """
        Build the attacker info block for an alert.
        Always uses src_ip. MAC comes from the running MAC table.
        """
        ip  = pkt.src_ip
        mac = self._mac_table.get(ip)
        mac_str, mac_note = _mac_display(ip, mac)
        return {
            "ip":       ip,
            "mac":      mac_str,
            "mac_note": mac_note,
            "is_local": _is_local(ip),
            "origin":   _origin_label(ip),
        }

    # ── Main entry ───────────────────────────────────────────

    def check(self, pkt: ParsedPacket) -> list[dict]:
        now = time.time()

        # Update MAC table — accept MAC from any packet (not just local)
        # so we catch VMware adapters on any subnet
        if pkt.src_mac:
            self._mac_table[pkt.src_ip] = pkt.src_mac

        # Track last-seen for ALL local IPs (for active_ips panel)
        if _is_local(pkt.src_ip):
            self._last_seen[pkt.src_ip] = now
        if _is_local(pkt.dst_ip):
            self._last_seen[pkt.dst_ip] = now

        # Never flag whitelisted IPs as attackers
        if pkt.src_ip in WHITELIST:
            return []

        alerts = []
        alerts += self._check_port_scan(pkt)
        alerts += self._check_syn_flood(pkt)
        alerts += self._check_icmp_flood(pkt)
        alerts += self._check_connection_rate(pkt)
        alerts += self._check_dns_abuse(pkt)
        return alerts

    # ── Detection Rules ──────────────────────────────────────

    def _check_port_scan(self, pkt: ParsedPacket) -> list:
        if pkt.protocol != "TCP" or pkt.dst_port is None:
            return []

        # Only scan traffic aimed at a LOCAL target
        if not _is_local(pkt.dst_ip):
            return []

        # ── KEY FIX: ignore response packets ──────────────────
        # When your machine scans the VM, the VM replies with RST or SYN-ACK.
        # Those reply packets have src=VM, dst=your_machine.
        # Without this guard, the engine would generate a SECOND "scan" alert
        # in the reverse direction — making it look like both sides are scanning.
        # We only count pure SYN packets (initiator side).
        if not pkt.is_syn:
            return []
        # Extra safety: skip if flags look like a response
        flags = str(pkt.tcp_flags or "")
        if flags in RESPONSE_FLAGS:
            return []

        cfg    = config.PORT_SCAN
        window = cfg["time_window"]
        now    = time.time()

        # Key = attacker→victim pair so we track "X scanning Y"
        key  = f"{pkt.src_ip}→{pkt.dst_ip}"
        hits = self._port_hits[key]
        hits.append((now, pkt.dst_port))
        hits = self._prune(hits, window)
        self._port_hits[key] = hits

        unique_ports = {h[1] for h in hits}
        if len(unique_ports) >= cfg["unique_ports_threshold"]:
            self._port_hits[key] = []
            return [{
                "type":     "PORT_SCAN",
                "src_ip":   pkt.src_ip,
                "dst_ip":   pkt.dst_ip,
                "severity": cfg["severity"],
                "attacker": self._attacker_block(pkt),
                "details": {
                    "unique_ports": sorted(unique_ports),
                    "count":        len(unique_ports),
                    "window_sec":   window,
                    "target":       pkt.dst_ip,
                    "direction":    f"{pkt.src_ip} → {pkt.dst_ip}",
                },
            }]
        return []

    def _check_syn_flood(self, pkt: ParsedPacket) -> list:
        # Only pure SYN, only to local target
        if not pkt.is_syn or not _is_local(pkt.dst_ip):
            return []

        cfg    = config.SYN_FLOOD
        window = cfg["time_window"]
        now    = time.time()

        key  = f"{pkt.src_ip}→{pkt.dst_ip}"
        hits = self._syn_hits[key]
        hits.append(now)
        hits = self._prune(hits, window)
        self._syn_hits[key] = hits

        if len(hits) >= cfg["packet_threshold"]:
            self._syn_hits[key] = []
            return [{
                "type":     "SYN_FLOOD",
                "src_ip":   pkt.src_ip,
                "dst_ip":   pkt.dst_ip,
                "severity": cfg["severity"],
                "attacker": self._attacker_block(pkt),
                "details": {
                    "syn_count":  len(hits),
                    "window_sec": window,
                    "target":     pkt.dst_ip,
                    "direction":  f"{pkt.src_ip} → {pkt.dst_ip}",
                },
            }]
        return []

    def _check_icmp_flood(self, pkt: ParsedPacket) -> list:
        if pkt.protocol != "ICMP":
            return []

        cfg    = config.ICMP_FLOOD
        window = cfg["time_window"]
        now    = time.time()

        hits = self._icmp_hits[pkt.src_ip]
        hits.append(now)
        hits = self._prune(hits, window)
        self._icmp_hits[pkt.src_ip] = hits

        if len(hits) >= cfg["packet_threshold"]:
            self._icmp_hits[pkt.src_ip] = []
            return [{
                "type":     "ICMP_FLOOD",
                "src_ip":   pkt.src_ip,
                "dst_ip":   pkt.dst_ip,
                "severity": cfg["severity"],
                "attacker": self._attacker_block(pkt),
                "details": {
                    "icmp_count": len(hits),
                    "window_sec": window,
                },
            }]
        return []

    def _check_connection_rate(self, pkt: ParsedPacket) -> list:
        if pkt.protocol not in ("TCP", "UDP"):
            return []

        # Only LAN→LAN: eliminates ALL internet traffic false positives
        if not (_is_local(pkt.src_ip) and _is_local(pkt.dst_ip)):
            return []

        cfg    = config.CONNECTION_RATE
        window = cfg["time_window"]
        now    = time.time()

        key  = f"{pkt.src_ip}→{pkt.dst_ip}"
        hits = self._conn_hits[key]
        hits.append(now)
        hits = self._prune(hits, window)
        self._conn_hits[key] = hits

        if len(hits) >= cfg["connections_threshold"]:
            self._conn_hits[key] = []
            return [{
                "type":     "CONNECTION_RATE_ANOMALY",
                "src_ip":   pkt.src_ip,
                "dst_ip":   pkt.dst_ip,
                "severity": cfg["severity"],
                "attacker": self._attacker_block(pkt),
                "details": {
                    "connections": len(hits),
                    "window_sec":  window,
                    "target":      pkt.dst_ip,
                    "direction":   f"{pkt.src_ip} → {pkt.dst_ip}",
                },
            }]
        return []

    def _check_dns_abuse(self, pkt: ParsedPacket) -> list:
        if not pkt.dns_query:
            return []

        # Skip all queries going to public DNS resolvers
        if pkt.dst_ip in WHITELIST:
            return []
        if pkt.dst_port == 53 and not _is_local(pkt.dst_ip):
            return []

        cfg    = config.DNS_ABUSE
        alerts = []

        # DNS tunneling: abnormally long subdomain label
        if pkt.dns_subdomain_length >= cfg["subdomain_length_threshold"]:
            alerts.append({
                "type":     "DNS_TUNNELING_SUSPECT",
                "src_ip":   pkt.src_ip,
                "dst_ip":   pkt.dst_ip,
                "severity": cfg["severity"],
                "attacker": self._attacker_block(pkt),
                "details": {
                    "query":            pkt.dns_query,
                    "subdomain_length": pkt.dns_subdomain_length,
                    "threshold":        cfg["subdomain_length_threshold"],
                },
            })

        # DNS flood: only against a local resolver
        if _is_local(pkt.dst_ip):
            window = cfg["time_window"]
            now    = time.time()
            hits   = self._dns_hits[pkt.src_ip]
            hits.append(now)
            hits = self._prune(hits, window)
            self._dns_hits[pkt.src_ip] = hits

            if len(hits) >= cfg["query_rate_threshold"]:
                self._dns_hits[pkt.src_ip] = []
                alerts.append({
                    "type":     "DNS_QUERY_FLOOD",
                    "src_ip":   pkt.src_ip,
                    "dst_ip":   pkt.dst_ip,
                    "severity": cfg["severity"],
                    "attacker": self._attacker_block(pkt),
                    "details": {
                        "query_count": len(hits),
                        "window_sec":  window,
                        "target":      pkt.dst_ip,
                    },
                })

        return alerts

    # ── Active IPs (LAN only) ────────────────────────────────

    def active_ips(self) -> list[dict]:
        """
        Return all local LAN IPs seen in the last 60 seconds.
        Uses _last_seen which is updated for EVERY local IP on every packet,
        regardless of whether Ethernet/MAC data is available.
        """
        now    = time.time()
        cutoff = now - 60
        result = []
        for ip, ts in self._last_seen.items():
            if ts >= cutoff and _is_local(ip):
                mac = self._mac_table.get(ip, "N/A")
                result.append({"ip": ip, "mac": mac, "is_local": True})
        return sorted(result, key=lambda d: d["ip"])
