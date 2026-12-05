# Member 2 - Report Notes (ML + evaluation)

## 1. Objective
Train a model that classifies a URL as phishing or benign using only the URL text, so that no link is ever opened.

## 2. Data
"Dataset of 1000 Images of Malicious and Benign QR codes" (2025): 500 benign and 500 malicious QR images.
Each image was decoded with Member 1's decoder (`tools/build_dataset_from_qr_images.py`) to get the URL; the label comes from the folder.
- 996 of 1000 images decoded (4 malicious images could not be read).
- 11 malicious QR codes ended with a "..." character (truncated URLs); it was removed.
- 1 duplicate URL removed -> **995 URLs: 500 benign, 495 malicious**.
Cleaning: empty rows removed, duplicate URLs removed **before** the split, URLs with conflicting labels removed, URLs the parser cannot read skipped.

## 3. Features
The same 19 numeric features as the rule-based detector (see Member 1, section 2). Using one shared feature set makes the two detectors comparable.

## 4. Method
- 70 / 15 / 15 stratified split into training, validation and test sets (fixed random seed 42).
- Models: Logistic Regression (with feature scaling) and Random Forest (200 trees), both with balanced class weights.
- Model selection on **validation F1**. The test set is used once, for the final numbers, so the reported results are not tuned to it.

## 5. Evaluation (test set, 150 URLs)

| Model | Accuracy | Precision | Recall | F1 | FP | FN |
|---|---|---|---|---|---|---|
| Logistic Regression | 0.933 | 0.945 | 0.920 | 0.932 | 4 | 6 |
| **Random Forest (selected)** | 0.933 | 0.933 | 0.933 | 0.933 | 5 | 5 |

Random Forest was selected because it had the higher validation F1 (0.953 vs 0.923). On the test set the two models are practically equal;
with only 150 test URLs, one URL changes accuracy by 0.7 %, so the difference is not meaningful.
Most important features (Random Forest): URL length (0.22), uses HTTPS (0.21), number of digits (0.12), special characters (0.11), domain length (0.10).
Typical mistakes: well-known sites with long names or unusual paths flagged as phishing, and phishing URLs on free hosting (webflow.io, weebly.com) that look like normal short sites.

Full numbers: `results/ml_metrics.json`, `ml_model_comparison.csv`, `ml_confusion_*.png`, `ml_feature_importance.png`, `ml_errors_test_set.csv`.

Report accuracy, precision, recall, F1 and the confusion matrix (`results/ml_metrics.json`, `ml_confusion_*.png`).
Discuss false negatives (phishing marked benign) as the more dangerous error, and false positives as the annoying one.
`ml_feature_importance.png` shows which features matter most. `ml_errors_test_set.csv` lists real mistakes to analyse.

## 5b. Rules vs ML vs hybrid (same 150 test URLs, `results/rules_vs_ml_vs_hybrid.csv`)

| Method | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Rules only | 0.580 | 0.929 | 0.173 | 0.292 |
| ML only | 0.933 | 0.933 | 0.933 | 0.933 |
| Hybrid (rules OR ML) | 0.927 | 0.921 | 0.933 | 0.927 |

Finding: on this dataset the current rules catch only 13 of 75 phishing URLs (very few false alarms, but low recall), and the simple OR hybrid did **not** improve on the ML model.
Reason: many malicious URLs here are ordinary-looking subdomains on free hosting platforms, with no suspicious words or IP addresses for the rules to trigger on.
This is an honest result for the research question; tuning the rules or weighting the two scores (Member 3) is future work.
`results/ml_vs_rules_samples.csv` compares both detectors on the 30 sample URLs. Cases where they disagree are the argument for the hybrid system (Member 3).

## 6. Limitations
- **Dataset bias:** 99.8 % of benign URLs use HTTPS and most are short homepages of popular sites, while only 56 % of malicious URLs use HTTPS and they are longer. The model partly learns "looks like a popular homepage", so real-world accuracy would probably be lower than 93 %.
- **Small data:** 995 URLs in total and 150 in the test set, so results have a wide margin of error.
- Only URL text is used: no page content, no domain age, no redirect checks.
- Public datasets can differ in style between the phishing and benign part (for example, scheme missing in one class), which can make scores look too good. Very high scores (above 99 %) should be checked for this.
- Results on a public dataset may not match real-world QR codes.
