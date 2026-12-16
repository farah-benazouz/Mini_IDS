
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from flask import Blueprint, jsonify, render_template

main = Blueprint("main", __name__)

BASE_DIR = Path(__file__).resolve().parent.parent
ALERTS_FILE = BASE_DIR / "alerts" / "alerts.jsonl"

TOP_LIMIT = 5


def load_alerts():
    alerts = []

    if ALERTS_FILE.exists():
        with open(ALERTS_FILE, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line:
                    continue
                try:
                    alerts.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    return alerts


def is_ml_alert(alert):
    return alert.get("rule_id", "").startswith("ML_")


def format_timestamp(value):
    """Convertit un horodatage ISO en format lisible (JJ/MM/AAAA HH:MM:SS)."""
    try:
        return datetime.fromisoformat(value).strftime("%d/%m/%Y %H:%M:%S")
    except (TypeError, ValueError):
        return value or "—"


def build_dashboard_data():
    alerts = load_alerts()

    total_alerts = len(alerts)
    ml_alerts = sum(1 for alert in alerts if is_ml_alert(alert))
    signature_alerts = total_alerts - ml_alerts

    ip_counter = Counter(alert.get("source_ip", "inconnue") for alert in alerts)
    rule_counter = Counter(alert.get("rule_name", "inconnue") for alert in alerts)
    severity_counter = Counter(
        alert.get("severity", "UNKNOWN").upper() for alert in alerts
    )

    # Les alertes les plus récentes en premier
    recent_alerts = []
    for alert in reversed(alerts):
        recent_alerts.append({
            "timestamp": format_timestamp(alert.get("timestamp")),
            "rule_id": alert.get("rule_id", ""),
            "rule_name": alert.get("rule_name", ""),
            "source_ip": alert.get("source_ip", ""),
            "description": alert.get("description", ""),
            "severity": alert.get("severity", "UNKNOWN").upper(),
            "engine": "ML" if is_ml_alert(alert) else "Signature",
        })

    return {
        "alerts": recent_alerts,
        "total_alerts": total_alerts,
        "ml_alerts": ml_alerts,
        "signature_alerts": signature_alerts,
        "unique_ips": len(ip_counter),
        "last_alert": recent_alerts[0]["timestamp"] if recent_alerts else None,
        "top_ips": ip_counter.most_common(TOP_LIMIT),
        "top_rules": rule_counter.most_common(TOP_LIMIT),
        "severities": dict(severity_counter),
    }


@main.route("/")
def index():
    return render_template("index.html", **build_dashboard_data())


@main.route("/api/alerts")
def api_alerts():
    """Point d'accès JSON utilisé par le tableau de bord pour l'actualisation automatique."""
    return jsonify(build_dashboard_data())
