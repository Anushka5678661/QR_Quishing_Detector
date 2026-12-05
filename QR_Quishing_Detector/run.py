"""One-click launcher: installs anything missing, then starts the app.

    python run.py            web app in your browser (default)
    python run.py desktop    desktop window
    python run.py demo       guided terminal demo
    python run.py menu       Member 1 menu program
    python run.py test       self-check
"""

import importlib.util
import os
import subprocess
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE)                       # always run from the project folder
sys.path.insert(0, BASE)

NEEDED = {"cv2": "opencv-python", "numpy": "numpy", "pandas": "pandas",
          "matplotlib": "matplotlib", "sklearn": "scikit-learn", "joblib": "joblib"}


def install_missing():
    missing = [pip for mod, pip in NEEDED.items() if importlib.util.find_spec(mod) is None]
    if missing:
        print("Installing:", ", ".join(missing), "(one time only)...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--user", *missing])


def model_ok():
    """If the saved model does not load on this PC's scikit-learn, retrain it (takes a few seconds)."""
    try:
        from quishing.ml_detector import MLDetector
        MLDetector().analyze_url("http://example.com")
        return True
    except Exception as error:
        print("Saved model could not be loaded ({}). Retraining...".format(type(error).__name__))
        return False


def main():
    what = sys.argv[1].lower() if len(sys.argv) > 1 else "web"
    install_missing()
    if not model_ok():
        subprocess.check_call([sys.executable, "train_model.py", "--csv", os.path.join("data", "qr_dataset.csv")])
    script = {"web": "demo_gui.py", "desktop": "desktop_app.py", "demo": "demo.py",
              "menu": "main.py", "test": os.path.join("tests", "test_rules.py")}.get(what)
    if script is None:
        sys.exit("Unknown option '{}'. Use: web, desktop, demo, menu, test".format(what))
    print("Starting", script, "...")
    sys.exit(subprocess.call([sys.executable, script]))


if __name__ == "__main__":
    main()
