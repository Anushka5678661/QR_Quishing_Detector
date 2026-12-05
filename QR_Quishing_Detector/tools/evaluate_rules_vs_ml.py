"""Compare rule-based, ML and a simple hybrid on the SAME test set used by train_model.py.

    python tools/evaluate_rules_vs_ml.py --csv data/qr_dataset.csv

Hybrid used here (simple example for the report; Member 3 builds the final one):
    hybrid = Phishing if the rules say Suspicious OR the ML says Phishing.
"""
import argparse
import json
import os
import sys

import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from train_model import SEED, build_feature_table, load_and_clean, score_model   # noqa: E402
from quishing.detector import RuleBasedDetector                                   # noqa: E402
from quishing.ml_detector import MLDetector                                       # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--csv", required=True)
args = parser.parse_args()

df = load_and_clean(args.csv, "url", "label", False)
X, y, urls = build_feature_table(df)
X_train, X_rest, y_train, y_rest = train_test_split(X, y, test_size=0.30, stratify=y, random_state=SEED)
X_val, X_test, y_val, y_test = train_test_split(X_rest, y_rest, test_size=0.50, stratify=y_rest, random_state=SEED)

rules, ml = RuleBasedDetector(), MLDetector()
rule_pred, ml_pred = [], []
for url in urls.loc[X_test.index]:
    rule_pred.append(int(rules.analyze_url(url)["label"] == "Suspicious"))
    ml_pred.append(int(ml.analyze_url(url)["label"] == "Phishing"))
hybrid_pred = [int(r or m) for r, m in zip(rule_pred, ml_pred)]

results = {"rules_only": score_model(y_test, rule_pred),
           "ml_only": score_model(y_test, ml_pred),
           "hybrid_rules_OR_ml": score_model(y_test, hybrid_pred)}
table = pd.DataFrame(results).T
print(table.to_string())
table.to_csv(os.path.join(ROOT, "results", "rules_vs_ml_vs_hybrid.csv"))
