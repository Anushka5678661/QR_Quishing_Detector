"""Creates a SYNTHETIC dataset only to check that train_model.py runs.

The numbers you get from it are meaningless. Use a real dataset
(PhiUSIIL, Kaggle 'Malicious URLs', PhishTank + Tranco) for your report.

    python tools/make_demo_dataset.py        -> data/demo_dataset.csv
"""

import os
import random

import pandas as pd

random.seed(1)
BENIGN_SITES = ["python.org", "wikipedia.org", "github.com", "bbc.co.uk", "nytimes.com",
                "stackoverflow.com", "mozilla.org", "khanacademy.org", "nasa.gov", "ubuntu.com"]
BENIGN_PATHS = ["", "/", "/about", "/docs/guide", "/news/2024/story", "/wiki/Main_Page", "/blog/post-1"]
WORDS = ["login", "verify", "secure", "account", "update", "bank", "wallet", "confirm"]
BRANDS = ["paypal", "amazon", "google", "microsoft", "netflix", "hdfc"]
BAD_TLDS = ["xyz", "top", "tk", "click", "icu"]


def benign():
    return "{}://www.{}{}".format(random.choice(["https"] * 8 + ["http"]),
                                  random.choice(BENIGN_SITES), random.choice(BENIGN_PATHS))


def phishing():
    kind = random.choice(["ip", "brand", "word", "short"])
    if kind == "ip":
        return "http://{}.{}.{}.{}/{}/{}".format(*[random.randint(1, 250) for _ in range(4)],
                                                 random.choice(WORDS), random.choice(WORDS))
    if kind == "brand":
        return "http://{}-{}.{}.{}/{}?id={}&user={}".format(
            random.choice(BRANDS), random.choice(WORDS), random.choice(["secure", "web", "app"]),
            random.choice(BAD_TLDS), random.choice(WORDS), random.randint(100, 99999), random.randint(1, 99))
    if kind == "word":
        return "https://{}-{}-{}.{}/{}".format(random.choice(WORDS), random.choice(WORDS),
                                               random.randint(10, 9999), random.choice(BAD_TLDS),
                                               random.choice(WORDS))
    return "https://bit.ly/{}{}".format(random.choice("abcXYZ"), random.randint(1000, 99999))


rows = [(benign(), 0) for _ in range(1500)] + [(phishing(), 1) for _ in range(1500)]
random.shuffle(rows)
path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "demo_dataset.csv")
pd.DataFrame(rows, columns=["url", "label"]).to_csv(path, index=False)
print("Created", path)
