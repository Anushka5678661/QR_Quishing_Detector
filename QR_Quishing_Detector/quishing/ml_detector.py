"""Member 2 - machine-learning detector.

Loads the model saved by train_model.py and classifies a URL as Phishing or
Benign. It uses the SAME 19 features as the rule-based detector
(quishing.url_features.ML_FEATURE_NAMES), so Member 3 can combine both.

Member 3 can import this file and call:
    from quishing.ml_detector import MLDetector
    ml = MLDetector()
    result = ml.analyze_url("http://192.168.1.5/login")
    # {'url':..., 'label': 'Phishing', 'probability': 0.97, 'risk_level': 'High', ...}
The URL is only analysed as text. It is never opened.
"""

import os

import joblib
import pandas as pd

from quishing.url_features import ML_FEATURE_NAMES, extract_features, features_to_vector

BASE_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_MODEL_PATH = os.path.join(BASE_FOLDER, "models", "phishing_model.joblib")


def get_ml_risk_level(probability):
    """Low / Medium / High - same wording as the rule-based risk level."""
    if probability >= 0.80:
        return "High"
    elif probability >= 0.50:
        return "Medium"
    return "Low"


class MLDetector:
    """Wraps the trained scikit-learn model."""

    def __init__(self, model_path=DEFAULT_MODEL_PATH, threshold=0.5):
        if not os.path.isfile(model_path):
            raise FileNotFoundError(
                "Model file not found: {}\nRun  python train_model.py --csv <dataset.csv>  first."
                .format(model_path))
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.model_name = bundle["name"]
        self.threshold = threshold

    def analyze_url(self, url):
        """Return a dictionary describing the ML verdict for one URL."""
        try:
            features = extract_features(url)
        except ValueError as error:
            return {"url": url, "label": "Not a URL", "probability": 0.0,
                    "risk_level": "Unknown", "model_name": self.model_name,
                    "explanation": str(error)}

        row = pd.DataFrame([features_to_vector(features)], columns=ML_FEATURE_NAMES)
        probability = float(self.model.predict_proba(row)[0][1])     # P(phishing)
        label = "Phishing" if probability >= self.threshold else "Benign"
        return {
            "url": features["url"],
            "label": label,
            "probability": round(probability, 4),
            "risk_level": get_ml_risk_level(probability),
            "model_name": self.model_name,
            "explanation": "{} estimates a {:.1f}% chance that this URL is phishing."
                           .format(self.model_name, probability * 100),
        }

    def __str__(self):
        return "MLDetector({}, threshold {})".format(self.model_name, self.threshold)
