"""Creates the 30 small sample QR codes (Unit III file handling + Unit VI Matplotlib).

QR size: every code is drawn about 300 x 300 pixels with a 4-module white
border (the 'quiet zone'), so it is small but still scans easily.
"""

import math
import os

import cv2
import matplotlib
matplotlib.use("Agg")                                  # save images without a window
import matplotlib.pyplot as plt
import pandas as pd

TARGET_SIZE = 300      # approximate width/height of each QR image in pixels
QUIET_ZONE = 4         # white border, measured in QR "squares"


def make_qr_array(text, target_size=TARGET_SIZE):
    """Return a black/white image (numpy array) of the QR code for `text`."""
    encoder = cv2.QRCodeEncoder.create()
    modules = encoder.encode(text)
    padded = cv2.copyMakeBorder(modules, QUIET_ZONE, QUIET_ZONE, QUIET_ZONE, QUIET_ZONE,
                                cv2.BORDER_CONSTANT, value=255)
    scale = max(4, math.floor(target_size / padded.shape[0]))
    return cv2.resize(padded, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)


def save_qr_image(text, path):
    image = make_qr_array(text)
    ok, buffer = cv2.imencode(".png", image)
    if not ok:
        raise ValueError("Could not create the PNG for: " + text)
    with open(path, "wb") as file:                    # binary write mode
        file.write(buffer.tobytes())
    return image.shape


def generate_sample_set(csv_path, output_folder):
    """Read the sample URL list and write one QR image per row. Returns row count."""
    table = pd.read_csv(csv_path)
    for _, row in table.iterrows():
        folder = os.path.join(output_folder, row["category"])
        os.makedirs(folder, exist_ok=True)
        save_qr_image(row["url"], os.path.join(folder, row["id"] + ".png"))
    return len(table)


def make_overview_sheet(csv_path, output_folder, sheet_path):
    """One picture showing all 30 QR codes with their names (for the report)."""
    table = pd.read_csv(csv_path)
    figure, axes = plt.subplots(5, 6, figsize=(14, 12))
    for axis, (_, row) in zip(axes.flatten(), table.iterrows()):
        axis.imshow(make_qr_array(row["url"]), cmap="gray")
        axis.set_title(row["id"], fontsize=8)
        axis.axis("off")
    figure.suptitle("Sample QR codes (30)", fontsize=14)
    figure.tight_layout()
    figure.savefig(sheet_path, dpi=100)
    plt.close(figure)
