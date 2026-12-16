
import yaml
from pathlib import Path
from collections import defaultdict
from scapy.all import IP, TCP, ICMP


class SignatureEngine:
    def __init__(self, rules_file=None):
        if rules_file is None:
            base_dir = Path(__file__).resolve().parent.parent
            rules_file = base_dir / "rules" / "signatures.yaml"

        with open(rules_file, "r", encoding="utf-8") as file:
            data = yaml.safe_load(file)

        self.rules = data.get("rules", [])
        self.packet_counts = defaultdict(int)
        self.ping_sources = defaultdict(set)

    def analyze_packet(self, packet):
        alerts = []

        if not packet.haslayer(IP):
            return alerts

        source_ip = packet[IP].src

        for rule in self.rules:
            rule_id = rule["id"]
            protocol = rule.get("protocol")

            if protocol == "TCP" and packet.haslayer(TCP):
                flags = str(packet[TCP].flags)

                if rule_id == "SYN_SCAN" and flags == "S":
                    alerts.append(self._make_alert(rule, source_ip))

                elif rule_id == "XMAS_SCAN" and flags == "FPU":
                    alerts.append(self._make_alert(rule, source_ip))

                elif rule_id == "NULL_SCAN" and flags == "":
                    alerts.append(self._make_alert(rule, source_ip))

                elif rule_id == "SYN_FLOOD" and flags == "S":
                    self.packet_counts[(rule_id, source_ip)] += 1

                    if self.packet_counts[(rule_id, source_ip)] >= rule.get("threshold", 100):
                        alerts.append(self._make_alert(rule, source_ip))

            elif protocol == "ICMP" and packet.haslayer(ICMP):
                if rule_id == "PING_SWEEP":
                    self.ping_sources[source_ip].add(packet[IP].dst)

                    if len(self.ping_sources[source_ip]) >= rule.get("threshold", 5):
                        alerts.append(self._make_alert(rule, source_ip))

                elif rule_id == "ICMP_FLOOD":
                    self.packet_counts[(rule_id, source_ip)] += 1

                    if self.packet_counts[(rule_id, source_ip)] >= rule.get("threshold", 100):
                        alerts.append(self._make_alert(rule, source_ip))

        return alerts

    @staticmethod
    def _make_alert(rule, source_ip):
        return {
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "source_ip": source_ip,
            "description": rule["description"],
            "severity": rule.get("severity", "HIGH")
        }

