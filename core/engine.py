# core/engine.py — Main Rule Engine

from core.parser import ParsedPacket
from core.anomaly import AnomalyEngine
from core.signature import SignatureEngine
from core.alerts import AlertManager


class RuleEngine:
    """
    Orchestrates the full detection pipeline per packet:
      ParsedPacket → [AnomalyEngine, SignatureEngine] → AlertManager
    """

    def __init__(self, alert_manager: AlertManager):
        self.alert_mgr = alert_manager
        self.anomaly = AnomalyEngine()
        self.signature = SignatureEngine()
        self._packets_processed = 0

    def process(self, pkt: ParsedPacket):
        self._packets_processed += 1

        # Run both engines
        findings = []
        findings += self.anomaly.check(pkt)
        findings += self.signature.check(pkt)

        for finding in findings:
            self.alert_mgr.dispatch(finding)

    def packets_processed(self) -> int:
        return self._packets_processed

    def active_ips(self) -> list[str]:
        return self.anomaly.active_ips()
