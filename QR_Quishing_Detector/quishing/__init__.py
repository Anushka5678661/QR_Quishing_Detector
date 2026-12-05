"""Quishing (QR phishing) project - Member 1 package.

Modules
-------
qr_decoder    : read a QR image and return the text inside it (never opens the URL)
url_features  : break a URL into measurable features
rules         : understandable phishing rules (OOP classes)
detector      : RuleBasedDetector - ties decoder + features + rules together
qr_generator  : creates the 30 sample QR codes used for testing
report        : CSV / text / chart reports using Pandas and Matplotlib
"""

__version__ = "1.0"
