"""Unit VI (Pandas + Matplotlib) and Unit III (file handling) - reports.

Turns a list of detector results into a table, a CSV, a text report and a chart.
"""

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from quishing.qr_decoder import find_image_files
import os


def results_to_dataframe(results):
    """Convert detector result dictionaries into a Pandas DataFrame."""
    rows = []
    for item in results:
        rows.append({
            "file": os.path.basename(item["source"]),
            "category": os.path.basename(os.path.dirname(item["source"])),
            "url": item["url"],
            "label": item["label"],
            "score": item["score"],
            "risk_level": item["risk_level"],
            "rules_triggered": ", ".join(r["rule_id"] for r in item["triggered_rules"]),
        })
    return pd.DataFrame(rows)


def evaluate(table, expected_csv):
    """Compare detector labels with the expected labels from sample_urls.csv."""
    expected = pd.read_csv(expected_csv)
    expected["file"] = expected["id"] + ".png"
    merged = table.merge(expected[["file", "expected"]], on="file")
    merged["correct"] = merged["label"] == merged["expected"]
    accuracy = round(merged["correct"].mean() * 100, 1)
    return merged, accuracy


def save_csv(table, path):
    table.to_csv(path, index=False)


def save_text_report(results, accuracy, path):
    """Write a readable report with the explanation of every scanned QR code."""
    with open(path, "w", encoding="utf-8") as file:
        file.write("QR PHISHING (QUISHING) - RULE-BASED DETECTION REPORT\n")
        file.write("=" * 56 + "\n")
        file.write("QR codes scanned : {}\n".format(len(results)))
        file.write("Accuracy vs expected labels : {}%\n\n".format(accuracy))
        for item in results:
            file.write("File : {}\n".format(os.path.basename(item["source"])))
            file.write("URL  : {}\n".format(item["url"]))
            file.write("{}\n".format(item["explanation"]))
            file.write("-" * 56 + "\n")


def save_score_chart(merged, path):
    """Bar chart of the rule score of every sample, coloured by category."""
    colors = {"benign": "tab:green", "suspicious": "tab:red",
              "shortened": "tab:orange", "ip_based": "tab:purple"}
    bar_colors = [colors.get(c, "gray") for c in merged["category"]]

    figure, axis = plt.subplots(figsize=(13, 5))
    axis.bar(merged["file"].str.replace(".png", "", regex=False), merged["score"], color=bar_colors)
    axis.axhline(3, color="black", linestyle="--", label="Suspicious threshold (3)")
    axis.set_xlabel("Sample QR code")
    axis.set_ylabel("Rule score")
    axis.set_title("Rule-based detector: score of each sample QR code")
    axis.tick_params(axis="x", rotation=90)
    axis.grid(axis="y", alpha=0.3)
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in colors.values()]
    axis.legend(handles + [axis.lines[0]], list(colors.keys()) + ["threshold = 3"])
    figure.tight_layout()
    figure.savefig(path, dpi=110)
    plt.close(figure)
