"""Unit III (file handling, exceptions, os) - reads a QR image and returns its text.

The URL inside the QR code is only READ as text. It is never opened,
so scanning a dangerous QR code with this program is safe.
"""

import os
import time

import cv2
import numpy as np

IMAGE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".bmp", ".webp")


def load_image(path):
    """Load an image as grayscale. Raises an exception if it cannot be read."""
    if not os.path.isfile(path):
        raise FileNotFoundError("Image not found: " + path)
    raw = np.fromfile(path, dtype=np.uint8)          # works with any file name/path
    image = cv2.imdecode(raw, cv2.IMREAD_GRAYSCALE)
    if image is None:
        raise ValueError("File is not a readable image: " + path)
    return image


def decode_qr_image(path):
    """Return the text stored in the QR code of the image at `path`.

    Several versions of the picture (normal, enlarged, shrunk, with extra
    white border) are tried, so small or tightly cropped QR codes still work.
    """
    image = load_image(path)
    detector = cv2.QRCodeDetector()

    versions = [image]
    for scale in (2.0, 3.0, 0.5):
        method = cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC
        versions.append(cv2.resize(image, None, fx=scale, fy=scale, interpolation=method))
    versions.append(cv2.copyMakeBorder(image, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255))

    for attempt in versions:
        text, _points, _straight = detector.detectAndDecode(attempt)
        if text:
            return text.strip()

    raise ValueError("No readable QR code found in: " + path)


def decode_with_time(path):
    """Decode a QR image and also return how many seconds it took."""
    start = time.time()
    text = decode_qr_image(path)
    return text, round(time.time() - start, 4)


def find_image_files(folder):
    """Return a sorted list of all image files inside `folder` (sub-folders included)."""
    found = []
    for current_folder, _subfolders, file_names in os.walk(folder):
        for name in file_names:
            if name.lower().endswith(IMAGE_EXTENSIONS):
                found.append(os.path.join(current_folder, name))
    found.sort()
    return found
