import json
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ALERTS_FILE = BASE_DIR / "alerts" / "alerts.jsonl"


class AlertManager:
    def __init__(self):
        ALERTS_FILE.parent.mkdir(parents=True, exist_ok=True)

    def generate_alert(self, rule_id, rule_name, source_ip, description):
        alert = {
            "timestamp": datetime.now().astimezone().isoformat(),
            "rule_id": rule_id,
            "rule_name": rule_name,
            "source_ip": source_ip,
            "description": description,
            "severity": "HIGH"
        }

        with open(ALERTS_FILE, "a", encoding="utf-8") as file:
            file.write(json.dumps(alert, ensure_ascii=False) + "\n")

        return alert