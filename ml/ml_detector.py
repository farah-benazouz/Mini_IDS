
import joblib
import pandas as pd
from pathlib import Path


class MLDetector:
    def __init__(self, model_path=None):
        if model_path is None:
            base_dir = Path(__file__).resolve().parent.parent
            model_path = base_dir / "ml" / "random_forest_ids.joblib"

        data = joblib.load(model_path)

        self.model = data["model"]
        self.encoder = data["encoder"]
        self.feature_columns = data["feature_columns"]

        print("MLDetector initialisé")
        print("Modèle Random Forest chargé")
        print("Nombre de caractéristiques :", len(self.feature_columns))

    def predict(self, flow_features):
        """
        Prédit la classe d'un enregistrement NSL-KDD.
        flow_features doit contenir les 41 caractéristiques originales.
        """

        if not isinstance(flow_features, dict):
            raise TypeError("Les caractéristiques doivent être fournies sous forme de dictionnaire.")

        input_df = pd.DataFrame([flow_features])

        categorical_columns = [
            "protocol_type",
            "service",
            "flag"
        ]

        missing = [
            column for column in categorical_columns
            if column not in input_df.columns
        ]

        if missing:
            raise ValueError(f"Colonnes catégorielles manquantes : {missing}")

        encoded_values = self.encoder.transform(
            input_df[categorical_columns]
        )

        encoded_columns = self.encoder.get_feature_names_out(
            categorical_columns
        )

        encoded_df = pd.DataFrame(
            encoded_values,
            columns=encoded_columns
        )

        numeric_df = input_df.drop(
            columns=categorical_columns
        )

        prepared_df = pd.concat(
            [numeric_df, encoded_df],
            axis=1
        )

        prepared_df = prepared_df.reindex(
            columns=self.feature_columns,
            fill_value=0
        )

        prediction = self.model.predict(prepared_df)[0]

        return prediction
