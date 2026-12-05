"""Member 2 demo: QR image (or typed URL) -> URL -> features -> ML verdict.

    python ml_demo.py                       scan the 11 QR codes in demo_qr/ (held-out TEST set)
    python ml_demo.py some_qr.png           scan one QR image
    python ml_demo.py http://example.com/x  check one URL typed as text
The URL is only read as text; it is never opened.
"""

import os
import sys

from quishing.ml_detector import MLDetector
from quishing.qr_decoder import IMAGE_EXTENSIONS, decode_qr_image
from quishing.url_features import ML_FEATURE_NAMES, extract_features

BASE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(BASE, "demo_qr")


def check(ml, text, truth=None):
    if text.lower().endswith(IMAGE_EXTENSIONS) and os.path.isfile(text):
        try:
            url = decode_qr_image(text).strip()
        except (FileNotFoundError, ValueError) as error:
            print("Could not read QR code:", error)
            return None
    else:
        url = text
    result = ml.analyze_url(url)
    print("\nURL          :", url)
    print("ML verdict   : {}  ({:.0f}% phishing, risk {})".format(
        result["label"], result["probability"] * 100, result["risk_level"]))
    if truth:
        ok = (result["label"] == "Phishing") == (truth == "malicious")
        print("True label   : {} -> {}".format(truth, "correct" if ok else "WRONG (real model mistake)"))
        return ok
    return None


def main():
    ml = MLDetector()
    print("Model:", ml)
    if len(sys.argv) > 1:
        check(ml, sys.argv[1])
        return
    good = total = 0
    for name in sorted(os.listdir(DEMO)):
        if name.lower().endswith(IMAGE_EXTENSIONS):
            total += 1
            good += bool(check(ml, os.path.join(DEMO, name), "malicious" if "malicious" in name else "benign"))
    print("\nCorrect: {} of {}".format(good, total))


if __name__ == "__main__":
    main()
