
from detection.signature_engine import SignatureEngine
from alerts.alert_manager import AlertManager
from ml.ml_detector import MLDetector
from ml.feature_extractor import FeatureExtractor


class IDSController:
    def __init__(self):
        self.signature_engine = SignatureEngine()
        self.ml_detector = MLDetector()
        self.feature_extractor = FeatureExtractor()
        self.alert_manager = AlertManager()

        print("IDSController initialisé")
        print("Nombre de règles :", len(self.signature_engine.rules))

    def analyze_packet(self, packet):
        alerts = self.signature_engine.analyze_packet(packet)

        for alert in alerts:
            self.alert_manager.generate_alert(
                rule_id=alert["rule_id"],
                rule_name=alert["rule_name"],
                source_ip=alert["source_ip"],
                description=alert["description"]
            )

        return alerts

    def analyze_ml(self, flow_features, source_ip="Inconnu"):
        features = self.feature_extractor.extract(flow_features)
        prediction = self.ml_detector.predict(features)

        if prediction == "attack":
            self.alert_manager.generate_alert(
                rule_id="ML_ATTACK_DETECTED",
                rule_name="Détection Machine Learning",
                source_ip=source_ip,
                description="Le modèle Random Forest a détecté un trafic suspect."
            )

        return prediction
