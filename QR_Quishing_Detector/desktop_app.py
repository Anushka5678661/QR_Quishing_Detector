"""QR phishing (quishing) detector - DESKTOP app (Tkinter window).

    python desktop_app.py

Runs on your own computer (Windows / macOS / Linux with Tk). It uses the same detectors and the same
scan_history.db as the web app (demo_gui.py), so history is shared between the two.

Tabs:  Scan | Camera | History | Model results
Pipeline: QR image -> URL (never opened) -> rule-based check + machine learning -> risk level.
Linux only: if the window does not start, install Tk first:  sudo apt install python3-tk
"""

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import cv2

from demo_gui import (DEMO_FOLDER, RESULT_IMAGES, RESULTS_FOLDER, RULES, analyze, clear_history, demo_files,
                      history_counts, history_csv, history_rows, read_csv, save_scan, scan_image_file)

LEVEL_COLOUR = {"HIGH": "#d62839", "MEDIUM": "#e08e0b", "LOW": "#2b9348"}
GOOD, BAD, WARN = "#2b9348", "#d62839", "#c27a00"
FONT = ("Segoe UI", 10)
BIG = ("Segoe UI", 26, "bold")
PREVIEW_SIZE = 240


def photo_from_bgr(image, max_side):
    """OpenCV image -> Tk PhotoImage (PPM data, no extra libraries needed)."""
    if image is None:
        return None
    if len(image.shape) == 2:
        image = cv2.cvtColor(image, cv2.COLOR_GRAY2RGB)
    else:
        image = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
    height, width = image.shape[:2]
    scale = min(max_side / width, max_side / height, 1.0) if max_side else 1.0
    if scale < 1.0:
        image = cv2.resize(image, (int(width * scale), int(height * scale)), interpolation=cv2.INTER_AREA)
    elif max_side and max(width, height) < max_side // 2:           # small QR images: enlarge with sharp pixels
        factor = max_side // max(width, height)
        image = cv2.resize(image, (width * factor, height * factor), interpolation=cv2.INTER_NEAREST)
    height, width = image.shape[:2]
    return tk.PhotoImage(data=b"P6 %d %d 255 " % (width, height) + image.tobytes())


class ResultPanel:
    """The right-hand side: shows the 4 pipeline steps for one scan."""

    def __init__(self, parent):
        self.frame = ttk.Frame(parent)
        self.message = ttk.Label(self.frame, text="Pick a QR code to start the scan.", font=FONT, foreground="#6b7490")
        self.message.pack(pady=60)
        self.body = ttk.Frame(self.frame)

        self.url_box = ttk.LabelFrame(self.body, text="1. Decoded QR code (the link is never opened)")
        self.url_label = ttk.Label(self.url_box, text="", font=("Consolas", 10), wraplength=560, justify="left")
        self.url_label.pack(anchor="w", padx=8, pady=8)

        self.rules_box = ttk.LabelFrame(self.body, text="2. Rule-based detector (Member 1)")
        self.rules_verdict = tk.Label(self.rules_box, text="", font=("Segoe UI", 10, "bold"), padx=10, pady=2)
        self.rules_verdict.pack(anchor="w", padx=8, pady=(8, 2))
        self.rules_list = tk.Listbox(self.rules_box, height=4, font=FONT, activestyle="none", borderwidth=0)
        self.rules_list.pack(fill="x", padx=8, pady=(0, 8))

        self.ml_box = ttk.LabelFrame(self.body, text="3. Machine-learning detector (Member 2)")
        self.ml_verdict = tk.Label(self.ml_box, text="", font=("Segoe UI", 10, "bold"), padx=10, pady=2)
        self.ml_verdict.pack(anchor="w", padx=8, pady=(8, 2))
        self.ml_bar = ttk.Progressbar(self.ml_box, maximum=100, length=300)
        self.ml_bar.pack(anchor="w", padx=8, pady=(0, 8))

        self.final_box = ttk.LabelFrame(self.body, text="4. Final decision")
        self.final_label = tk.Label(self.final_box, text="", font=BIG, fg="white", pady=10)
        self.final_label.pack(fill="x", padx=8, pady=(8, 4))
        self.advice = ttk.Label(self.final_box, text="", font=FONT, wraplength=560, justify="center")
        self.advice.pack(padx=8)
        self.truth = ttk.Label(self.final_box, text="", font=("Segoe UI", 10, "bold"))
        self.truth.pack(pady=(4, 8))

    def show_message(self, text):
        self.body.pack_forget()
        self.message.config(text=text)
        self.message.pack(pady=60)

    def show(self, d):
        if "error" in d:
            self.show_message(d["error"])
            return
        self.message.pack_forget()
        for box in (self.url_box, self.rules_box, self.ml_box, self.final_box):
            box.pack(fill="x", pady=5)
        self.body.pack(fill="both", expand=True)
        self.url_label.config(text=d["url"])

        if d.get("rules"):
            rules = d["rules"]
            colour = GOOD if rules["label"] == "Safe" else BAD
            self.rules_verdict.config(text="{}   (score {} / {})".format(rules["label"], rules["score"], rules["max_score"]),
                                      fg=colour)
            self.rules_list.delete(0, "end")
            for rule in rules["triggered"] or [{"name": "No rule triggered", "points": 0}]:
                text = rule["name"] + (" (+{})".format(rule["points"]) if rule["points"] else "")
                self.rules_list.insert("end", "  - " + text)
            self.rules_box.pack(fill="x", pady=5, before=self.ml_box)
        else:
            self.rules_box.pack_forget()

        ml = d["ml"]
        percent = round(ml["probability"] * 100)
        self.ml_verdict.config(text="{}   ({}% chance of phishing, {})".format(ml["label"], percent, ml["model"]),
                               fg=BAD if ml["label"] == "Phishing" else GOOD)
        self.ml_bar["value"] = percent

        level = d["final"]["level"]
        self.final_label.config(text=level + " RISK", bg=LEVEL_COLOUR[level])
        self.advice.config(text=d["final"]["advice"])
        if d.get("truth"):
            ok = d.get("correct")
            self.truth.config(text="True label: {}  ->  {}".format(
                d["truth"].upper(), "correct" if ok else "WRONG (a real model mistake, shown on purpose)"),
                foreground=GOOD if ok else BAD)
        else:
            self.truth.config(text="")


class App:
    def __init__(self, root):
        self.root = root
        root.title("QR Code Phishing (Quishing) Detector")
        root.geometry("1120x740")
        root.minsize(900, 620)
        self.keep = []                      # keeps PhotoImages alive (otherwise Tk shows nothing)
        self.capture = None
        self.camera_job = None
        self.qr_reader = cv2.QRCodeDetector()
        self.frame_count = 0

        header = ttk.Frame(root)
        header.pack(fill="x", padx=16, pady=(12, 4))
        ttk.Label(header, text="QR Code Phishing (Quishing) Detector", font=("Segoe UI", 18, "bold")).pack(anchor="w")
        ttk.Label(header, text="QR image -> URL (never opened) -> rules + machine learning -> risk level -> history",
                  foreground="#6b7490").pack(anchor="w")

        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=16, pady=10)
        self.scan_tab, self.camera_tab = ttk.Frame(self.tabs), ttk.Frame(self.tabs)
        self.history_tab, self.model_tab = ttk.Frame(self.tabs), ttk.Frame(self.tabs)
        for frame, name in ((self.scan_tab, "Scan"), (self.camera_tab, "Camera"),
                            (self.history_tab, "History"), (self.model_tab, "Model results")):
            self.tabs.add(frame, text="  " + name + "  ")
        self.tabs.bind("<<NotebookTabChanged>>", self.on_tab_change)

        self.build_scan_tab()
        self.build_camera_tab()
        self.build_history_tab()
        self.build_model_tab()
        root.protocol("WM_DELETE_WINDOW", self.close)

    # ---------------------------------------------------------------- Scan tab
    def build_scan_tab(self):
        left = ttk.Frame(self.scan_tab, width=330)
        left.pack(side="left", fill="y", padx=10, pady=10)
        left.pack_propagate(False)

        ttk.Button(left, text="Choose QR image...", command=self.choose_image).pack(fill="x", pady=(0, 8))
        self.preview = ttk.Label(left, text="QR preview", anchor="center", relief="groove")
        self.preview.pack(fill="x", ipady=6)

        ttk.Label(left, text="Demo QR codes (unseen test data)", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(14, 2))
        self.demo_names = demo_files()
        self.demo_list = tk.Listbox(left, height=8, font=FONT, exportselection=False)
        for number, name in enumerate(self.demo_names, 1):
            self.demo_list.insert("end", "  Demo QR #{}".format(number))
        self.demo_list.pack(fill="x")
        self.demo_list.bind("<<ListboxSelect>>", self.scan_demo)
        ttk.Label(left, text="True label is shown after each scan.\nMistakes are included on purpose.",
                  foreground="#6b7490").pack(anchor="w", pady=2)

        ttk.Label(left, text="Or type a URL", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(12, 2))
        self.url_entry = ttk.Entry(left)
        self.url_entry.pack(fill="x")
        self.url_entry.bind("<Return>", lambda event: self.check_url())
        ttk.Button(left, text="Check URL", command=self.check_url).pack(fill="x", pady=6)

        self.scan_result = ResultPanel(self.scan_tab)
        self.scan_result.frame.pack(side="left", fill="both", expand=True, padx=10, pady=10)

    def set_preview(self, image):
        photo = photo_from_bgr(image, PREVIEW_SIZE)
        if photo is None:
            self.preview.config(image="", text="QR preview")
            return
        self.keep = [photo]
        self.preview.config(image=photo, text="")

    def choose_image(self):
        path = filedialog.askopenfilename(
            title="Choose a QR code image",
            filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp *.webp"), ("All files", "*.*")])
        if not path:
            return
        self.demo_list.selection_clear(0, "end")
        self.set_preview(cv2.imread(path))
        result = scan_image_file(path)
        save_scan(result, "upload")
        self.scan_result.show(result)

    def scan_demo(self, event=None):
        picked = self.demo_list.curselection()
        if not picked:
            return
        name = self.demo_names[picked[0]]
        path = os.path.join(DEMO_FOLDER, name)
        self.set_preview(cv2.imread(path))
        result = scan_image_file(path, "malicious" if "malicious" in name else "benign")
        save_scan(result, "demo")
        self.scan_result.show(result)

    def check_url(self):
        url = self.url_entry.get().strip()
        if not url:
            self.scan_result.show_message("Type a URL first.")
            return
        self.demo_list.selection_clear(0, "end")
        self.set_preview(None)
        result = analyze(url)
        save_scan(result, "typed")
        self.scan_result.show(result)

    # ---------------------------------------------------------------- Camera tab
    def build_camera_tab(self):
        left = ttk.Frame(self.camera_tab)
        left.pack(side="left", fill="y", padx=10, pady=10)
        self.video = ttk.Label(left, text="Camera is off", anchor="center", relief="groove", width=60)
        self.video.pack(ipady=110)
        buttons = ttk.Frame(left)
        buttons.pack(fill="x", pady=8)
        self.cam_start = ttk.Button(buttons, text="Start camera", command=self.start_camera)
        self.cam_start.pack(side="left")
        self.cam_stop = ttk.Button(buttons, text="Stop camera", command=self.stop_camera, state="disabled")
        self.cam_stop.pack(side="left", padx=6)
        self.cam_status = ttk.Label(left, text="Hold a QR code in front of the camera. It is scanned automatically.",
                                    foreground="#6b7490", wraplength=420, justify="left")
        self.cam_status.pack(anchor="w")
        self.camera_result = ResultPanel(self.camera_tab)
        self.camera_result.show_message("Start the camera and hold a QR code in front of it.")
        self.camera_result.frame.pack(side="left", fill="both", expand=True, padx=10, pady=10)

    def start_camera(self):
        if self.capture is not None:
            return
        capture = cv2.VideoCapture(0)
        if not capture.isOpened():
            capture.release()
            self.cam_status.config(text="No camera found or access is blocked. Use the Scan tab to choose an image.")
            return
        self.capture = capture
        self.cam_start.config(state="disabled")
        self.cam_stop.config(state="normal")
        self.cam_status.config(text="Looking for a QR code...")
        self.camera_tick()

    def stop_camera(self):
        if self.camera_job is not None:
            self.root.after_cancel(self.camera_job)
            self.camera_job = None
        if self.capture is not None:
            self.capture.release()
            self.capture = None
        self.cam_start.config(state="normal")
        self.cam_stop.config(state="disabled")
        self.video.config(image="", text="Camera is off")

    def camera_tick(self):
        if self.capture is None:
            return
        ok, frame = self.capture.read()
        if ok:
            self.process_frame(frame)
        if self.capture is not None:
            self.camera_job = self.root.after(40, self.camera_tick)

    def process_frame(self, frame):
        """Show one camera frame; every 8th frame look for a QR code. Stops the camera when one is found."""
        photo = photo_from_bgr(frame, 480)
        self.keep_frame = photo
        self.video.config(image=photo, text="")
        self.frame_count += 1
        if self.frame_count % 8:
            return None
        text, _, _ = self.qr_reader.detectAndDecode(frame)
        text = (text or "").strip()
        if not text:
            return None
        result = analyze(text)
        save_scan(result, "camera")
        self.camera_result.show(result)
        self.cam_status.config(text="QR code found. Scan saved to History. Press Start camera to scan another.")
        self.stop_camera()
        self.keep_frame = photo               # keep the last picture on screen
        self.video.config(image=photo, text="")
        return result

    # ---------------------------------------------------------------- History tab
    def build_history_tab(self):
        stats = ttk.Frame(self.history_tab)
        stats.pack(fill="x", padx=10, pady=(10, 4))
        self.stat_labels = {}
        for key, title, colour in (("total", "scans", "#1c2333"), ("HIGH", "high risk", BAD),
                                   ("MEDIUM", "medium risk", WARN), ("LOW", "low risk", GOOD)):
            box = ttk.Frame(stats, relief="groove", padding=10)
            box.pack(side="left", padx=6)
            number = tk.Label(box, text="0", font=("Segoe UI", 20, "bold"), fg=colour)
            number.pack()
            ttk.Label(box, text=title, foreground="#6b7490").pack()
            self.stat_labels[key] = number

        buttons = ttk.Frame(self.history_tab)
        buttons.pack(fill="x", padx=10, pady=6)
        ttk.Button(buttons, text="Refresh", command=self.refresh_history).pack(side="left")
        ttk.Button(buttons, text="Export CSV...", command=self.export_history).pack(side="left", padx=6)
        ttk.Button(buttons, text="Clear history", command=self.clear_all).pack(side="left")

        columns = ("time", "source", "url", "rules", "ml", "risk")
        self.history_table = ttk.Treeview(self.history_tab, columns=columns, show="headings", height=16)
        for column, title, width in (("time", "Time", 140), ("source", "Source", 70), ("url", "URL", 380),
                                     ("rules", "Rules", 90), ("ml", "ML", 130), ("risk", "Risk", 80)):
            self.history_table.heading(column, text=title)
            self.history_table.column(column, width=width, anchor="w")
        self.history_table.tag_configure("HIGH", foreground=BAD)
        self.history_table.tag_configure("MEDIUM", foreground=WARN)
        self.history_table.tag_configure("LOW", foreground=GOOD)
        self.history_table.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def refresh_history(self):
        counts = history_counts()
        for key, label in self.stat_labels.items():
            label.config(text=str(counts.get(key, 0)))
        self.history_table.delete(*self.history_table.get_children())
        for row in history_rows():
            self.history_table.insert("", "end", tags=(row["final_level"],), values=(
                row["ts"], row["source"], row["url"], row["rule_label"] or "-",
                "{}% {}".format(round(row["ml_prob"] * 100), row["ml_label"]), row["final_level"]))

    def export_history(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="scan_history.csv",
                                            filetypes=[("CSV file", "*.csv")])
        if path:
            with open(path, "wb") as file:
                file.write(history_csv())
            messagebox.showinfo("Export", "Saved " + path)

    def clear_all(self):
        if messagebox.askyesno("Clear history", "Delete all saved scans?"):
            clear_history()
            self.refresh_history()

    # ---------------------------------------------------------------- Model results tab
    def build_model_tab(self):
        top = ttk.Frame(self.model_tab)
        top.pack(fill="x", padx=10, pady=10)
        ttk.Label(top, text="Rules vs machine learning vs hybrid (150 unseen test URLs)",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w")
        names = {"rules_only": "Rules only", "ml_only": "Machine learning only", "hybrid_rules_OR_ml": "Hybrid (rules OR ML)"}
        rows = [(names.get(r[""], r[""]),) + tuple("{:.3f}".format(float(r[k])) for k in ("accuracy", "precision", "recall", "f1"))
                for r in read_csv("rules_vs_ml_vs_hybrid.csv")]
        self.add_table(top, ("Method", "Accuracy", "Precision", "Recall", "F1"), rows)

        ttk.Label(top, text="The two ML models (test set)", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 0))
        rows = [(r[""],) + tuple("{:.3f}".format(float(r[k])) for k in ("accuracy", "precision", "recall", "f1"))
                for r in read_csv("ml_model_comparison.csv")]
        self.add_table(top, ("Model", "Accuracy", "Precision", "Recall", "F1"), rows)

        pictures = ttk.Frame(self.model_tab)
        pictures.pack(fill="both", expand=True, padx=10)
        self.model_images = []
        for name in RESULT_IMAGES:
            path = os.path.join(RESULTS_FOLDER, name)
            if os.path.isfile(path):
                photo = photo_from_bgr(cv2.imread(path), 330)
                self.model_images.append(photo)
                ttk.Label(pictures, image=photo, relief="groove").pack(side="left", padx=6, anchor="n")

    @staticmethod
    def add_table(parent, columns, rows):
        table = ttk.Treeview(parent, columns=columns, show="headings", height=max(len(rows), 1))
        for column in columns:
            table.heading(column, text=column)
            table.column(column, width=170 if column in ("Method", "Model") else 90, anchor="w")
        for row in rows:
            table.insert("", "end", values=row)
        table.pack(fill="x", pady=4)

    # ---------------------------------------------------------------- misc
    def on_tab_change(self, event=None):
        selected = self.tabs.index(self.tabs.select())
        if selected != 1:
            self.stop_camera()
        if selected == 2:
            self.refresh_history()

    def close(self):
        self.stop_camera()
        self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
