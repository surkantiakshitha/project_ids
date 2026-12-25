# core/signature.py — Payload Signature Matching

import ipaddress
from core.parser import ParsedPacket
import config


def _mac_note(src_ip: str, src_mac: str) -> str:
    try:
        local = ipaddress.ip_address(src_ip).is_private
    except ValueError:
        local = False
    if not src_mac:
        return "unavailable"
    return src_mac if local else f"{src_mac} (router/gateway — external IP)"


class SignatureEngine:
    def check(self, pkt: ParsedPacket) -> list[dict]:
        if not pkt.payload:
            return []

        alerts = []
        payload_upper = pkt.payload.upper()

        try:
            local = ipaddress.ip_address(pkt.src_ip).is_private
        except ValueError:
            local = False

        attacker = {
            "ip":       pkt.src_ip,
            "mac":      pkt.src_mac or "N/A",
            "mac_note": _mac_note(pkt.src_ip, pkt.src_mac),
            "is_local": local,
        }

        for attack_name, rule in config.SIGNATURES.items():
            matched = [
                p.decode(errors="ignore")
                for p in rule["patterns"]
                if p.upper() in payload_upper
            ]
            if matched:
                alerts.append({
                    "type": f"SIGNATURE_{attack_name}",
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "severity": rule["severity"],
                    "attacker": attacker,
                    "details": {
                        "matched_patterns": matched,
                        "dst_port": pkt.dst_port,
                        "payload_preview": pkt.payload[:120].decode(errors="ignore"),
                    },
                })

        return alerts
