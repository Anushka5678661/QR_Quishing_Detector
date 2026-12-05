# QR Code Phishing (Quishing) Detector - Complete Project

`QR image -> decode URL (never opened) -> rule-based check + machine learning -> risk level -> history`

| Part | What it covers | Where |
|---|---|---|
| **Member 1** | QR decoding, URL features, rule-based detector | `quishing/qr_decoder.py`, `url_features.py`, `rules.py`, `detector.py`, `main.py`, `tests/` |
| **Member 2** | dataset, ML models, evaluation, trained model | `train_model.py`, `quishing/ml_detector.py`, `tools/`, `models/`, `results/`, `data/` |
| **Application** | web app, desktop app, scan history, demos | `demo_gui.py`, `desktop_app.py`, `demo.py`, `ml_demo.py` |

## Quick start
```
pip install -r requirements.txt
python demo_gui.py        # web app in your browser (scan, camera, history, model results)
python desktop_app.py     # same app as a desktop window (run on your own computer)
python demo.py            # guided terminal demo
python main.py            # Member 1's menu program
```
Documents: `docs/REPORT_NOTES.md` (Member 1 + Member 2 report notes), `docs/REPORT_NOTES_MEMBER2.md` (Member 2 only), `docs/DEMO_GUIDE.md` (demo script).
Detailed sections for each part follow below.

---

# QR Phishing (Quishing) Detection - Member 1

**Part:** QR scanner + URL feature extraction + rule-based phishing detector
**Course:** Python Programming (CSEG1021) - only syllabus topics are used.

## What it does
`QR image -> decode (OpenCV) -> URL text -> features -> 16 rules -> Safe / Suspicious + score + reasons`

The URL is **only read as text, never opened**, so scanning a malicious QR code is safe.

## Setup and run
```
pip install -r requirements.txt        # Python 3.10 or newer (uses the match statement)
python main.py                         # menu
python main.py sample_qr_codes/ip_based/ip_based_01.png     # scan one image
python tests/test_rules.py             # self-check (decodes all 30 QR codes)
```
Menu: 1 scan one QR - 2 scan a folder - 3 type a URL - 4 regenerate the 30 sample QR codes - 5 scan all samples and save report + chart.

## Folder layout
```
main.py                  menu / command line
quishing/
  qr_decoder.py          QR image -> text
  url_features.py        URL -> feature dictionary
  rules.py               16 rules (OOP classes)
  detector.py            RuleBasedDetector (final output)
  qr_generator.py        creates the sample QR codes
  report.py              CSV, text report, chart (Pandas + Matplotlib)
data/sample_urls.csv     the 30 sample URLs with expected labels
sample_qr_codes/         30 PNG files (benign 10, suspicious 10, shortened 5, ip_based 5)
results/                 scan_results.csv, detection_report.txt, score_chart.png, ALL_30_QR_overview.png
tests/test_rules.py      assert-based tests
docs/REPORT_NOTES.md     text you can adapt for the report
```
Each QR is about 290 x 290 px with a white border, so it is small but scans without problems.

## Output for the other members (integration contract)
```python
from quishing.detector import RuleBasedDetector
detector = RuleBasedDetector()
result = detector.analyze_image("qr.png")       # or detector.analyze_url("https://...")
```
`result` is a dictionary:

| Key | Meaning |
|---|---|
| `url` | URL found in the QR code |
| `label` | `Safe`, `Suspicious` or `Not a URL` |
| `score`, `max_score` | rule points and the highest possible points |
| `risk_level` | `Low` / `Medium` / `High` (score 0-2 / 3-5 / 6+) |
| `triggered_rules` | list of `{rule_id, name, points, reason}` |
| `explanation`, `recommendation` | text for the GUI (Member 3) |
| `features` | feature dictionary |

**For Member 2 (ML):** use the same feature names. `quishing.url_features.ML_FEATURE_NAMES` lists the 19 numeric features and `features_to_vector(features)` returns them in a fixed order.

## The 16 rules (threshold: score >= 3 means Suspicious)
| ID | Rule | Points |
|---|---|---|
| R01 | IP address instead of domain | 4 |
| R02 | URL shortener | 3 |
| R03 | Brand name in a domain that does not belong to it | 3 |
| R04 | `@` symbol in URL | 3 |
| R05 | Suspicious keywords (login, verify, secure...) | 2 (3 if two or more) |
| R06 | Suspicious TLD (.xyz, .top, .tk...) | 2 |
| R07 | Punycode / look-alike domain | 2 |
| R08 | 3 or more subdomains | 2 |
| R09 | HTTP instead of HTTPS | 1 |
| R10 | URL longer than 75 characters | 1 |
| R11 | Domain longer than 30 characters | 1 |
| R12 | 2 or more hyphens in domain | 1 |
| R13 | 4 or more digits in domain | 1 |
| R14 | 4 or more query parameters | 1 |
| R15 | 8 or more special characters | 1 |
| R16 | Explicit port number | 1 |

Weights and the threshold are easy to change in `rules.py` and `detector.py`.

## Where each syllabus unit is used
| Unit | Topics used | Where |
|---|---|---|
| I | variables, strings, operators, if/elif, loops, `match`, input/print | `main.py`, all modules |
| II | lists, tuples, sets, dictionaries, functions, default/variable arguments, lambda, `filter` | `url_features.py`, `detector.py` |
| III | file handling (`with`, read/write), try/except/else/finally, raise, assert, modules and packages, `os`, `sys`, `time`, `math`, regular expressions | `qr_decoder.py`, `url_features.py`, `report.py`, `tests/` |
| IV | not used here - the GUI and database are Member 3's work | - |
| V | classes, constructor, class/object variables, private member, abstract class, inheritance, polymorphism, `__str__` | `rules.py`, `detector.py` |
| VI | NumPy arrays (image data), Pandas DataFrame + CSV, Matplotlib bar chart and subplots | `report.py`, `qr_generator.py` |

Note: OpenCV is the only non-syllabus library. It was named in the project plan for QR decoding.

---

# Member 2 - Machine Learning + Evaluation

**Part:** dataset cleaning, ML models, training/testing, performance evaluation.
It reuses Member 1's feature code, so both detectors read the URL in exactly the same way.

## Train (needs a real labelled dataset)
```
pip install -r requirements.txt
python train_model.py --csv path/to/dataset.csv --url-col url --label-col label
```
Options: `--flip-labels` (if 1 means benign in your file), `--max-rows 100000` (faster run).
**If your dataset is a folder of QR images** (like the "1000 images of malicious and benign QR codes" set), first convert it to a URL table:
```
python tools/build_dataset_from_qr_images.py "path/to/extracted/dataset" --out data/qr_dataset.csv
python train_model.py --csv data/qr_dataset.csv --url-col url --label-col label
```
The tool decodes every image with Member 1's decoder (the URL is only read, never opened) and takes the label from the folder name
(`--benign-words` / `--malicious-words` set which words to look for).
Put your dataset in `data/` (it is not included). Suggested sources: PhiUSIIL Phishing URL dataset (UCI),
Kaggle "Malicious URLs dataset", or PhishTank (phishing) + Tranco top sites (benign).
`python tools/make_demo_dataset.py` makes a SYNTHETIC file only to test that the code runs; never use its numbers in the report.

## What train_model.py does
1. Loads the CSV, drops empty rows, **removes duplicate URLs before splitting** (prevents data leakage) and drops URLs with conflicting labels.
2. Extracts the 19 features (`ML_FEATURE_NAMES`) with `quishing/url_features.py`.
3. Splits 70 % train / 15 % validation / 15 % test (stratified).
4. Trains Logistic Regression and Random Forest on the training part only.
5. Chooses the better model by **validation F1**; the test set is used only for the final report.
6. Saves everything below.

| File | Content |
|---|---|
| `models/phishing_model.joblib` | selected model (used by `MLDetector`) |
| `results/ml_metrics.json` | accuracy, precision, recall, F1, TP/TN/FP/FN for both models |
| `results/ml_model_comparison.csv` | the two models side by side |
| `results/ml_confusion_*.png` | confusion matrices (test set) |
| `results/ml_feature_importance.png` | Random Forest feature importance |
| `results/ml_errors_test_set.csv` | misclassified test URLs (false positives / negatives) |
| `results/ml_vs_rules_samples.csv` | rule result vs ML result on the 30 sample URLs |

## Output for Member 3 (integration contract)
```python
from quishing.ml_detector import MLDetector
ml = MLDetector()                      # loads models/phishing_model.joblib
result = ml.analyze_url("http://192.168.1.5/login")
```
| Key | Meaning |
|---|---|
| `url` | analysed URL |
| `label` | `Phishing`, `Benign` or `Not a URL` |
| `probability` | chance of phishing, 0.0 - 1.0 |
| `risk_level` | `Low` (<0.5) / `Medium` (0.5-0.8) / `High` (>=0.8) |
| `model_name`, `explanation` | text for the GUI |

In the menu of `main.py`, option 6 shows the ML verdict for a typed URL.

## Results obtained (dataset: 1000 QR images)
Random Forest selected; test accuracy 93.3 %, precision 93.3 %, recall 93.3 %, F1 93.3 % (150 test URLs).
Rules only: F1 0.29; simple hybrid (rules OR ML): F1 0.93. Details in `docs/REPORT_NOTES.md` and `results/`.
Regenerate everything with:
```
python tools/build_dataset_from_qr_images.py "path/to/images" --out data/qr_dataset.csv
python train_model.py --csv data/qr_dataset.csv
python tools/evaluate_rules_vs_ml.py --csv data/qr_dataset.csv
```

## Demo
`python demo.py` runs a guided terminal demo with 11 test-set QR codes (`demo_qr/`). See `docs/DEMO_GUIDE.md` for the talking points.

## Web app (browser) - `python demo_gui.py`
Opens the app in your browser (runs only on your own computer, port 8765). Tabs:
- **Scan:** upload or drop a QR image, click one of 11 demo QR codes, or type a URL.
- **Camera:** live camera scan (press *Capture & scan* or tick *Auto-scan*). Frames are analysed on your computer only.
- **History:** every scan is saved in `scan_history.db` (SQLite) with counts of high/medium/low risk, CSV download and a clear button.
- **Model results:** tables and charts from the evaluation.

Each scan shows: decoded URL (never opened) -> rule result -> ML probability -> final risk and advice.

## Desktop app (Tkinter window) - `python desktop_app.py`
Same four tabs as the web app (Scan, Camera, History, Model results) in a normal desktop window, using the same detectors and the same `scan_history.db`.
Run it on your own computer (Windows or macOS: Tk is included with Python; Linux: `sudo apt install python3-tk`).
It cannot open a window inside a GitHub Codespace (no screen there) - use the web app (`python demo_gui.py`) in a Codespace.
