"""Live demo of the QR phishing detector (QR image -> URL -> rules + ML -> verdict).

    python demo.py                 guided demo with the 11 QR codes in demo_qr/ (press Enter between codes)
    python demo.py --auto          same, without pauses
    python demo.py some_qr.png     scan one QR image of your own

The URL inside the QR code is only READ as text. It is never opened.
The 11 demo QR codes come from the held-out TEST set: the model never saw them while training.
Their file names start with the true label (benign / malicious), which is shown at the end of each scan.
"""

import argparse
import json
import os
import sys
import time

from quishing.detector import RuleBasedDetector
from quishing.ml_detector import MLDetector
from quishing.qr_decoder import IMAGE_EXTENSIONS, decode_qr_image

BASE = os.path.dirname(os.path.abspath(__file__))
DEMO_FOLDER = os.path.join(BASE, "demo_qr")
os.system("")                                       # lets Windows terminals show colours
RED, GREEN, YELLOW, CYAN, BOLD, END = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[1m", "\033[0m"


def hybrid_verdict(rule_result, ml_result):
    """Simple demo hybrid: both flag = HIGH, one flags = MEDIUM, none = LOW."""
    flags = int(rule_result["label"] == "Suspicious") + int(ml_result["label"] == "Phishing")
    return {2: ("HIGH RISK", RED), 1: ("MEDIUM RISK", YELLOW), 0: ("LOW RISK", GREEN)}[flags]


def step(number, title):
    print("\n{}{}STEP {}: {}{}".format(BOLD, CYAN, number, title, END))
    time.sleep(PAUSE_STEP)


def scan(path, truth=None):
    print("\n" + "=" * 72)
    print("{}Scanning: {}{}".format(BOLD, os.path.basename(path), END))
    print("=" * 72)

    step(1, "Decode the QR image (OpenCV)")
    try:
        url = decode_qr_image(path).strip()
    except (FileNotFoundError, ValueError) as error:
        print(RED + "Could not read this QR code: {}".format(error) + END)
        return None
    print("Decoded text :", url)
    print("(the link is NOT opened)")

    step(2, "Rule-based detector (Member 1)")
    rules = RuleBasedDetector().analyze_url(url)
    colour = RED if rules["label"] == "Suspicious" else GREEN
    print("Verdict      : {}{}{}   score {}/{}".format(colour, rules["label"], END, rules["score"], rules["max_score"]))
    if rules["triggered_rules"]:
        for rule in rules["triggered_rules"][:4]:
            print("  - {} (+{})".format(rule["name"], rule["points"]))
    else:
        print("  - no rule triggered")

    step(3, "Machine-learning detector (Member 2, Random Forest)")
    ml = MLDETECTOR.analyze_url(url)
    colour = RED if ml["label"] == "Phishing" else GREEN
    print("Verdict      : {}{}{}   probability of phishing {:.0f}%".format(colour, ml["label"], END, ml["probability"] * 100))

    step(4, "Combined decision (simple demo hybrid; Member 3 builds the final one)")
    text, colour = hybrid_verdict(rules, ml)
    print("Final        : {}{}{}{}".format(BOLD, colour, text, END))
    print("Advice       :", rules["recommendation"] if text != "LOW RISK" else "No warning signs found, but stay careful.")

    if truth:
        flagged = text != "LOW RISK"
        correct = flagged == (truth == "malicious")
        print("\nGround truth : {}  ->  {}".format(
            truth.upper(), (GREEN + "correct" if correct else RED + "WRONG (shown on purpose)") + END))
    return {"file": os.path.basename(path), "truth": truth, "rule": rules["label"], "ml": ml["label"], "final": text}


def show_summary():
    print("\n" + "=" * 72)
    print("{}OVERALL RESULTS on the held-out test set (150 URLs){}".format(BOLD, END))
    print("=" * 72)
    path = os.path.join(BASE, "results", "rules_vs_ml_vs_hybrid.csv")
    if os.path.isfile(path):
        import pandas as pd
        table = pd.read_csv(path, index_col=0)[["accuracy", "precision", "recall", "f1"]].round(3)
        print(table.to_string())
    print("\nFiles with charts are in the results/ folder (confusion matrices, feature importance).")


def main():
    global MLDETECTOR, PAUSE_STEP
    parser = argparse.ArgumentParser()
    parser.add_argument("image", nargs="?", help="scan one QR image instead of the demo folder")
    parser.add_argument("--auto", action="store_true", help="do not wait for Enter between QR codes")
    args = parser.parse_args()
    PAUSE_STEP = 0 if args.auto else 0.6

    try:
        MLDETECTOR = MLDetector()
    except FileNotFoundError as error:
        sys.exit(str(error))

    print(BOLD + "\nQR CODE PHISHING (QUISHING) DETECTOR - DEMO" + END)
    print("QR image -> URL -> rule-based + machine learning -> risk level")

    if args.image:
        scan(args.image)
        return

    files = sorted(f for f in os.listdir(DEMO_FOLDER) if f.lower().endswith(IMAGE_EXTENSIONS))
    results = []
    for number, name in enumerate(files, 1):
        if not args.auto:
            input("\nPress Enter to scan QR code {} of {} ...".format(number, len(files)))
        truth = "malicious" if "malicious" in name else "benign"
        outcome = scan(os.path.join(DEMO_FOLDER, name), truth)
        if outcome:
            results.append(outcome)

    correct = sum((r["final"] != "LOW RISK") == (r["truth"] == "malicious") for r in results)
    print("\n{}Demo result: {} of {} QR codes classified correctly.{}".format(BOLD, correct, len(results), END))
    print("The wrong ones are real model mistakes: a missed phishing page on free hosting and a famous site flagged.")
    show_summary()


if __name__ == "__main__":
    main()
