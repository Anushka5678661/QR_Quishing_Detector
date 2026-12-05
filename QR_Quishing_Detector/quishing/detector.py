"""Units II, III and V - the rule-based detector.

Pipeline:  QR image -> text -> features -> rules -> verdict

Member 3 can import this file and call:
    detector = RuleBasedDetector()
    result = detector.analyze_image("qr.png")     # or detector.analyze_url("https://...")
The result is a plain dictionary (see make_result below).
"""

from quishing.qr_decoder import decode_qr_image
from quishing.rules import build_default_rules
from quishing.url_features import extract_features

DEFAULT_THRESHOLD = 3          # score at or above this => Suspicious


def get_risk_level(score):
    """Low / Medium / High - helps Member 3 build the final LOW/MEDIUM/HIGH risk."""
    if score >= 6:
        return "High"
    elif score >= DEFAULT_THRESHOLD:
        return "Medium"
    return "Low"


def build_explanation(label, score, triggered):
    """Write a short plain-English explanation of the verdict."""
    if not triggered:
        return "No phishing rules were triggered (score 0). The link looks normal."
    lines = ["Verdict: {} (rule score {}).".format(label, score), "Reasons:"]
    for number, item in enumerate(triggered, start=1):
        lines.append("  {}. {} (+{})".format(number, item["reason"], item["points"]))
    return "\n".join(lines)


def build_recommendation(label):
    if label == "Suspicious":
        return "Do NOT open this link or enter any password, OTP or card details."
    if label == "Safe":
        return "No warning signs found, but always check the website address before logging in."
    return "Scan a different QR code."


class RuleBasedDetector:
    """Scores a URL with the rule set and returns a Safe / Suspicious verdict."""

    def __init__(self, rules=None, threshold=DEFAULT_THRESHOLD):
        self.rules = rules if rules is not None else build_default_rules()
        self.__threshold = threshold                 # private data member
        self.scans_done = 0

    def get_threshold(self):
        return self.__threshold

    def max_score(self):
        return sum(rule.weight + (1 if rule.__class__.__name__ == "KeywordRule" else 0)
                   for rule in self.rules)

    def analyze_url(self, url, source="typed URL"):
        """Analyse a URL string. Never opens the URL."""
        try:
            features = extract_features(url)
        except ValueError as error:
            return self.make_error_result(source, str(error), url)

        triggered = []
        score = 0
        for rule in self.rules:
            if rule.check(features):
                points = rule.get_score(features)
                score += points
                triggered.append({
                    "rule_id": rule.rule_id,
                    "name": rule.name,
                    "points": points,
                    "reason": rule.get_reason(features),
                })

        label = "Suspicious" if score >= self.__threshold else "Safe"
        return {
            "source": source,
            "url": features["url"],
            "label": label,
            "score": score,
            "max_score": self.max_score(),
            "risk_level": get_risk_level(score),
            "triggered_rules": triggered,
            "explanation": build_explanation(label, score, triggered),
            "recommendation": build_recommendation(label),
            "features": features,
        }

    def analyze_image(self, image_path):
        """Decode a QR image, then analyse the URL inside it."""
        try:
            text = decode_qr_image(image_path)
        except (FileNotFoundError, ValueError) as error:
            return self.make_error_result(image_path, str(error), "")
        else:
            result = self.analyze_url(text, source=image_path)
            return result
        finally:
            self.scans_done += 1                      # runs after every scan

    @staticmethod
    def make_error_result(source, message, url):
        return {
            "source": source,
            "url": url,
            "label": "Not a URL",
            "score": 0,
            "max_score": 0,
            "risk_level": "Unknown",
            "triggered_rules": [],
            "explanation": message,
            "recommendation": build_recommendation("Not a URL"),
            "features": {},
        }

    def __str__(self):
        return "RuleBasedDetector({} rules, threshold {})".format(len(self.rules), self.__threshold)
