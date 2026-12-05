# Demo guide (about 5 minutes)

## Run
```
pip install -r requirements.txt
python demo.py              # guided: press Enter for each QR code
python demo.py --auto       # no pauses
python demo.py my_qr.png    # scan any QR image you bring
python demo_gui.py          # GUI version in the browser (recommended for showing sir)
```
Use a large terminal window (full screen). Open a few images from `demo_qr/` on the screen too, so sir can see the QR codes.

## What to say
1. **Problem (30 s):** People scan QR codes without seeing the link. Attackers hide phishing links in them (quishing).
2. **Pipeline (30 s):** QR image -> decode URL (the link is never opened) -> rule-based check (Member 1) + machine-learning check (Member 2) -> combined risk (Member 3).
3. **Run the demo (3 min):** 11 QR codes taken from the *test set*, which the model never saw in training.
   - Codes 02 and 10: both detectors agree -> HIGH RISK.
   - Codes 03, 05, 06: the rules miss them, the ML catches them -> shows why ML is needed.
   - Code 07: a famous benign site flagged by the ML (false positive) -> a real mistake.
   - Code 08: a phishing page on free hosting that both miss (false negative) -> the limit of URL-only features.
4. **Results (1 min):** the table at the end: ML F1 0.93, rules F1 0.29, simple hybrid 0.93.
5. **Limitations (30 s):** small dataset (995 URLs, 150 test); benign URLs are mostly popular homepages with HTTPS, so real-world accuracy is likely lower.

## Likely questions
- *Why not open the link?* Opening a malicious link can itself cause harm, so we analyse only the text.
- *Why did the hybrid not improve?* The rules caught only 13 of 75 phishing URLs in the test set; many malicious URLs have no obvious warning signs. Weighted combination is future work.
- *Is 93% reliable?* It is on a small test set and a dataset with bias, so treat it as an estimate.
