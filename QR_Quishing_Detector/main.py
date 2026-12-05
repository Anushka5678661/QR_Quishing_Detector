"""Quishing project - Member 1: QR scanner + rule-based phishing detector.

Run:  python main.py                 (menu)
      python main.py path/to/qr.png  (scan one image directly)
"""

import os
import sys
import time

from quishing.detector import RuleBasedDetector
from quishing.ml_detector import MLDetector
from quishing.qr_decoder import find_image_files
from quishing.qr_generator import generate_sample_set, make_overview_sheet
from quishing import report

BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
SAMPLE_CSV = os.path.join(BASE_FOLDER, "data", "sample_urls.csv")
SAMPLE_FOLDER = os.path.join(BASE_FOLDER, "sample_qr_codes")
RESULTS_FOLDER = os.path.join(BASE_FOLDER, "results")


def show_result(result):
    print("\n" + "=" * 60)
    print("Source        :", result["source"])
    print("URL           :", result["url"])
    print("Verdict       :", result["label"])
    print("Rule score    : {} / {}".format(result["score"], result["max_score"]))
    print("Risk level    :", result["risk_level"])
    print(result["explanation"])
    print("Recommendation:", result["recommendation"])
    print("=" * 60)


def scan_folder(detector, folder):
    """Scan every QR image in a folder and return the list of results."""
    files = find_image_files(folder)
    if not files:
        print("No images found in", folder)
        return []
    start = time.time()
    results = [detector.analyze_image(path) for path in files]
    print("Scanned {} images in {:.2f} seconds.".format(len(files), time.time() - start))
    return results


def run_evaluation(detector):
    """Scan all samples, compare with expected labels, save CSV/text/chart."""
    results = scan_folder(detector, SAMPLE_FOLDER)
    if not results:
        return
    os.makedirs(RESULTS_FOLDER, exist_ok=True)
    table = report.results_to_dataframe(results)
    merged, accuracy = report.evaluate(table, SAMPLE_CSV)

    report.save_csv(merged, os.path.join(RESULTS_FOLDER, "scan_results.csv"))
    report.save_text_report(results, accuracy, os.path.join(RESULTS_FOLDER, "detection_report.txt"))
    report.save_score_chart(merged, os.path.join(RESULTS_FOLDER, "score_chart.png"))

    print(merged.groupby("category")[["score"]].mean().round(2))
    print("Correct: {} of {}  (accuracy {}%)".format(merged["correct"].sum(), len(merged), accuracy))
    print("Files saved in:", RESULTS_FOLDER)


def generate_samples():
    os.makedirs(RESULTS_FOLDER, exist_ok=True)
    count = generate_sample_set(SAMPLE_CSV, SAMPLE_FOLDER)
    make_overview_sheet(SAMPLE_CSV, SAMPLE_FOLDER, os.path.join(RESULTS_FOLDER, "ALL_30_QR_overview.png"))
    print("Created {} QR codes in {}".format(count, SAMPLE_FOLDER))


def show_ml_result(url):
    """Member 2: show the machine-learning verdict for a URL (needs models/phishing_model.joblib)."""
    try:
        ml = MLDetector()
    except FileNotFoundError as error:
        print(error)
        return
    result = ml.analyze_url(url)
    print("\nML verdict    :", result["label"])
    print("Probability   :", result["probability"])
    print("Risk level    :", result["risk_level"])
    print(result["explanation"])


def menu():
    detector = RuleBasedDetector()
    print(detector)
    while True:
        print("\n--- QUISHING DETECTOR (Member 1) ---")
        print("1. Scan one QR image")
        print("2. Scan all QR images in a folder")
        print("3. Check a URL by typing it (no QR)")
        print("4. Generate the 30 sample QR codes")
        print("5. Scan samples + save report and chart")
        print("6. Check a URL with the ML model (Member 2)")
        print("0. Exit")
        choice = input("Choose: ").strip()

        match choice:
            case "1":
                show_result(detector.analyze_image(input("QR image path: ").strip().strip('"')))
            case "2":
                folder = input("Folder path [{}]: ".format(SAMPLE_FOLDER)).strip().strip('"') or SAMPLE_FOLDER
                for result in scan_folder(detector, folder):
                    print("{:<16} {:<11} score {:>2}  {}".format(
                        os.path.basename(result["source"]), result["label"],
                        result["score"], result["url"]))
            case "3":
                show_result(detector.analyze_url(input("URL: ").strip()))
            case "4":
                generate_samples()
            case "5":
                run_evaluation(detector)
            case "6":
                show_ml_result(input("URL: ").strip())
            case "0":
                print("Goodbye.")
                sys.exit(0)
            case _:
                print("Invalid choice, try again.")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        show_result(RuleBasedDetector().analyze_image(sys.argv[1]))
    else:
        menu()
