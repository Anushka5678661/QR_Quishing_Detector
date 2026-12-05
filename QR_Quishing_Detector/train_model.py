"""Member 2 - train and evaluate the phishing-URL classifiers.

Usage:
    python train_model.py --csv path/to/dataset.csv --url-col url --label-col label

Steps: load -> clean -> remove duplicates -> extract the 19 features from
quishing/url_features.py -> split 70/15/15 -> train Logistic Regression and
Random Forest -> choose the best on VALIDATION F1 -> report on TEST -> save.

Internal label convention: 1 = phishing, 0 = benign.
"""

import argparse
import json
import os

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score, confusion_matrix,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from quishing.detector import RuleBasedDetector
from quishing.ml_detector import DEFAULT_MODEL_PATH, MLDetector
from quishing.url_features import ML_FEATURE_NAMES, extract_features, features_to_vector

BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
RESULTS_FOLDER = os.path.join(BASE_FOLDER, "results")
SAMPLE_CSV = os.path.join(BASE_FOLDER, "data", "sample_urls.csv")
SEED = 42
PHISHING_WORDS = {"phishing", "bad", "malicious", "malware", "defacement", "1", "-1"}


def load_and_clean(path, url_col, label_col, flip):
    df = pd.read_csv(path)[[url_col, label_col]]
    df.columns = ["url", "label"]
    print("Raw rows:", len(df))

    df = df.dropna()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.len() > 3]

    if df["label"].dtype == object:                       # text labels
        df["label"] = df["label"].astype(str).str.lower().str.strip().map(
            lambda text: 1 if text in PHISHING_WORDS else 0)
    else:
        df["label"] = df["label"].astype(int)
    if flip:
        df["label"] = 1 - df["label"]

    before = len(df)
    df = df.drop_duplicates(subset="url")                 # BEFORE splitting: no leakage
    print("Removed {} duplicate URLs".format(before - len(df)))
    df = df.groupby("url").filter(lambda g: g["label"].nunique() == 1)

    print("Clean rows:", len(df))
    print("Class balance (1 = phishing):")
    print(df["label"].value_counts().to_string())
    return df.reset_index(drop=True)


def build_feature_table(df):
    """Run Member 1's extract_features on every URL. Unparseable URLs are skipped."""
    rows, kept = [], []
    for index, url in zip(df.index, df["url"]):
        try:
            rows.append(features_to_vector(extract_features(url)))
            kept.append(index)
        except ValueError:
            pass
    skipped = len(df) - len(kept)
    if skipped:
        print("Skipped {} URLs the feature extractor could not parse".format(skipped))
    X = pd.DataFrame(rows, columns=ML_FEATURE_NAMES, index=kept)
    return X, df.loc[kept, "label"], df.loc[kept, "url"]


def score_model(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "accuracy": round(accuracy_score(y_true, y_pred), 4),
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
        "true_negatives": int(tn), "false_positives": int(fp),
        "false_negatives": int(fn), "true_positives": int(tp),
    }


def compare_with_rules(ml):
    """Run both detectors on Member 1's 30 sample URLs (useful for the hybrid discussion)."""
    if not os.path.isfile(SAMPLE_CSV):
        return
    samples = pd.read_csv(SAMPLE_CSV)
    rules = RuleBasedDetector()
    records = []
    for _, row in samples.iterrows():
        rule_result = rules.analyze_url(row["url"])
        ml_result = ml.analyze_url(row["url"])
        records.append({"id": row["id"], "category": row["category"], "url": row["url"],
                        "rule_label": rule_result["label"], "rule_score": rule_result["score"],
                        "ml_label": ml_result["label"], "ml_probability": ml_result["probability"]})
    table = pd.DataFrame(records)
    table["agree"] = (table["rule_label"].eq("Suspicious")) == (table["ml_label"].eq("Phishing"))
    table.to_csv(os.path.join(RESULTS_FOLDER, "ml_vs_rules_samples.csv"), index=False)
    print("\nRules vs ML on the 30 sample URLs: they agree on {} of {}."
          .format(int(table["agree"].sum()), len(table)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True, help="dataset with a URL column and a label column")
    parser.add_argument("--url-col", default="url")
    parser.add_argument("--label-col", default="label")
    parser.add_argument("--flip-labels", action="store_true", help="use if 1 means benign in your file")
    parser.add_argument("--max-rows", type=int, default=0, help="random subset for speed (0 = all)")
    args = parser.parse_args()

    os.makedirs(RESULTS_FOLDER, exist_ok=True)
    os.makedirs(os.path.dirname(DEFAULT_MODEL_PATH), exist_ok=True)

    df = load_and_clean(args.csv, args.url_col, args.label_col, args.flip_labels)
    if args.max_rows and len(df) > args.max_rows:
        df = df.sample(args.max_rows, random_state=SEED).reset_index(drop=True)

    X, y, urls = build_feature_table(df)

    # 70 % train / 15 % validation / 15 % test, same phishing ratio in each part
    X_train, X_rest, y_train, y_rest = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=SEED)
    X_val, X_test, y_val, y_test = train_test_split(
        X_rest, y_rest, test_size=0.50, stratify=y_rest, random_state=SEED)
    print("\nTrain {} | Validation {} | Test {}".format(len(X_train), len(X_val), len(X_test)))

    models = {
        "LogisticRegression": make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=1000, class_weight="balanced")),
        "RandomForest": RandomForestClassifier(
            n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=SEED),
    }

    validation = {}
    for name, model in models.items():
        model.fit(X_train, y_train)                       # learn from TRAIN only
        validation[name] = score_model(y_val, model.predict(X_val))
        print("[VALIDATION] {:<20} F1 {:.4f}  recall {:.4f}".format(
            name, validation[name]["f1"], validation[name]["recall"]))

    best = max(validation, key=lambda name: validation[name]["f1"])
    print("\nSelected model (best validation F1):", best)

    test = {name: score_model(y_test, model.predict(X_test)) for name, model in models.items()}
    for name, result in test.items():
        print("[TEST] {:<20} {}".format(name, result))

    # ---- save model, metrics, tables, charts
    joblib.dump({"model": models[best], "features": ML_FEATURE_NAMES, "name": best}, DEFAULT_MODEL_PATH)

    with open(os.path.join(RESULTS_FOLDER, "ml_metrics.json"), "w") as file:
        json.dump({"selected_model": best, "validation": validation, "test": test}, file, indent=2)

    comparison = pd.DataFrame(test).T
    comparison.insert(0, "validation_f1", [validation[n]["f1"] for n in comparison.index])
    comparison.to_csv(os.path.join(RESULTS_FOLDER, "ml_model_comparison.csv"))

    errors = urls.loc[X_test.index].to_frame()
    errors["true_label"] = y_test
    errors["predicted"] = models[best].predict(X_test)
    errors = errors[errors["true_label"] != errors["predicted"]]
    errors.to_csv(os.path.join(RESULTS_FOLDER, "ml_errors_test_set.csv"), index=False)

    for name, model in models.items():
        fig, ax = plt.subplots(figsize=(4.2, 4))
        ConfusionMatrixDisplay.from_estimator(
            model, X_test, y_test, display_labels=["Benign", "Phishing"], ax=ax, colorbar=False)
        ax.set_title(name + " (test set)")
        fig.tight_layout()
        fig.savefig(os.path.join(RESULTS_FOLDER, "ml_confusion_{}.png".format(name)), dpi=150)
        plt.close(fig)

    importance = pd.Series(models["RandomForest"].feature_importances_,
                           index=ML_FEATURE_NAMES).sort_values()
    fig, ax = plt.subplots(figsize=(6.5, 6))
    importance.plot.barh(ax=ax)
    ax.set_title("Random Forest - feature importance")
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS_FOLDER, "ml_feature_importance.png"), dpi=150)
    plt.close(fig)

    print("\nSaved model to", DEFAULT_MODEL_PATH)
    print("Saved metrics, tables and charts in", RESULTS_FOLDER)
    compare_with_rules(MLDetector())


if __name__ == "__main__":
    main()
