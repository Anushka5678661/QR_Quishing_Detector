"""Turn a folder of labelled QR-code IMAGES into a URL dataset (CSV) for train_model.py.

Pipeline:  QR image -> decode (Member 1's decoder, URL is only read, never opened)
           -> url,label row.

The label comes from the folder (or file) name:
    path contains a benign word     -> label 0
    path contains a malicious word  -> label 1
    anything else                   -> skipped (and counted)

Usage:
    python tools/build_dataset_from_qr_images.py "C:/path/to/extracted/dataset"
Optional:
    --out data/qr_dataset.csv
    --benign-words benign,legit,good
    --malicious-words malicious,phishing,bad
Then:
    python train_model.py --csv data/qr_dataset.csv --url-col url --label-col label
"""

import argparse
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from quishing.qr_decoder import IMAGE_EXTENSIONS, decode_qr_image   # noqa: E402


def label_from_path(path, benign_words, malicious_words):
    low = path.lower()
    is_benign = any(word in low for word in benign_words)
    is_bad = any(word in low for word in malicious_words)
    if is_benign and not is_bad:
        return 0
    if is_bad and not is_benign:
        return 1
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder")
    parser.add_argument("--out", default=os.path.join("data", "qr_dataset.csv"))
    parser.add_argument("--benign-words", default="benign,legit,good,safe")
    parser.add_argument("--malicious-words", default="malicious,phishing,bad,quishing")
    args = parser.parse_args()

    benign_words = [w.strip().lower() for w in args.benign_words.split(",") if w.strip()]
    malicious_words = [w.strip().lower() for w in args.malicious_words.split(",") if w.strip()]

    rows, no_label, failed = [], 0, []
    for root, _, files in os.walk(args.folder):
        for name in sorted(files):
            if not name.lower().endswith(IMAGE_EXTENSIONS):
                continue
            path = os.path.join(root, name)
            label = label_from_path(os.path.relpath(path, args.folder), benign_words, malicious_words)
            if label is None:
                no_label += 1
                continue
            try:
                text = decode_qr_image(path)
            except (FileNotFoundError, ValueError):
                failed.append(path)
                continue
            rows.append({"url": text.strip().rstrip("\u2026").strip(), "label": label, "source_image": os.path.relpath(path, args.folder)})

    df = pd.DataFrame(rows)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    df.to_csv(args.out, index=False)

    print("Decoded {} QR images -> {}".format(len(df), args.out))
    if len(df):
        print(df["label"].map({0: "benign (0)", 1: "malicious (1)"}).value_counts().to_string())
    print("Skipped (folder name has no benign/malicious word):", no_label)
    print("Could not decode:", len(failed))
    for path in failed[:10]:
        print("   ", path)
    if no_label:
        print("Tip: use --benign-words / --malicious-words to match your folder names.")


if __name__ == "__main__":
    main()
