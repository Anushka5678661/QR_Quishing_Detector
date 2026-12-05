"""Simple assert-based tests (Unit III: assert). Run:  python tests/test_rules.py"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from quishing.detector import RuleBasedDetector
from quishing.qr_decoder import find_image_files, decode_qr_image
from quishing.url_features import extract_features, is_ip_address, parse_url

detector = RuleBasedDetector()

# --- URL features
assert is_ip_address("192.168.1.1") is True
assert is_ip_address("999.1.1.1") is False
assert extract_features("https://bit.ly/abc123")["is_shortener"] == 1
assert extract_features("http://10.0.0.5/login")["has_ip"] == 1
assert extract_features("https://www.python.org/")["uses_https"] == 1

# --- verdicts
assert detector.analyze_url("https://www.python.org/")["label"] == "Safe"
assert detector.analyze_url("http://192.168.10.25/login.php")["label"] == "Suspicious"
assert detector.analyze_url("https://bit.ly/3xYzAbC")["label"] == "Suspicious"
assert detector.analyze_url("http://paypal.com.account-verify.top/login")["label"] == "Suspicious"

# --- non-URL QR content and bad input are handled, not crashed
assert detector.analyze_url("WIFI:S:home;T:WPA;P:pass;;")["label"] == "Not a URL"
assert detector.analyze_url("hello world")["label"] == "Not a URL"
try:
    parse_url("")
    raise AssertionError("empty text should raise ValueError")
except ValueError:
    pass
assert detector.analyze_image("missing_file.png")["label"] == "Not a URL"

# --- every sample QR code decodes and gets the expected label
import pandas as pd
base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
expected = pd.read_csv(os.path.join(base, "data", "sample_urls.csv"))
files = find_image_files(os.path.join(base, "sample_qr_codes"))
assert len(files) == 30, "expected 30 sample QR codes, found {}".format(len(files))
for path in files:
    name = os.path.basename(path)[:-4]
    row = expected[expected["id"] == name].iloc[0]
    assert decode_qr_image(path) == row["url"], "decode mismatch for " + name
    assert detector.analyze_image(path)["label"] == row["expected"], "wrong label for " + name

print("All tests passed.")
