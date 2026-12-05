"""QR phishing (quishing) detector - full web app with camera, history and model results.

    python demo_gui.py

Starts a small local server (only on your own computer, http://127.0.0.1:8765) and opens the page in your browser.
Press Ctrl+C in the terminal to stop.

Tabs:  Scan (upload / demo QR codes / typed URL) | Camera (live scan) | History (saved in SQLite) | Model results.
Pipeline: QR image -> URL (never opened) -> rule-based check + machine learning -> risk level.
Works with or without Member 1's rule detector; without it only the ML result is shown.
"""

import csv
import io
import json
import os
import sqlite3
import tempfile
import threading
import webbrowser
from contextlib import closing
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from quishing.ml_detector import MLDetector
from quishing.qr_decoder import IMAGE_EXTENSIONS, decode_qr_image

try:
    from quishing.detector import RuleBasedDetector
    RULES = RuleBasedDetector()
except ImportError:
    RULES = None

BASE = os.path.dirname(os.path.abspath(__file__))
DEMO_FOLDER = os.path.join(BASE, "demo_qr")
RESULTS_FOLDER = os.path.join(BASE, "results")
DB_PATH = os.path.join(BASE, "scan_history.db")
RESULT_IMAGES = ["ml_confusion_RandomForest.png", "ml_confusion_LogisticRegression.png", "ml_feature_importance.png"]
SOURCES = {"upload", "camera", "demo", "typed"}
MAX_UPLOAD = 10 * 1024 * 1024
PORT = 8765
ML = MLDetector()


# ---------------------------------------------------------------- history (SQLite)
def db():
    con = sqlite3.connect(DB_PATH)
    con.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, source TEXT, "
                "url TEXT, rule_label TEXT, rule_score INTEGER, ml_label TEXT, ml_prob REAL, final_level TEXT)")
    return con


def save_scan(result, source):
    if "error" in result:
        return
    rules = result.get("rules")
    with closing(db()) as con, con:
        con.execute("INSERT INTO scans (ts, source, url, rule_label, rule_score, ml_label, ml_prob, final_level) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), source, result["url"],
                     rules["label"] if rules else None, rules["score"] if rules else None,
                     result["ml"]["label"], result["ml"]["probability"], result["final"]["level"]))


def history_rows(limit=500):
    with closing(db()) as con:
        cur = con.execute("SELECT id, ts, source, url, rule_label, rule_score, ml_label, ml_prob, final_level "
                          "FROM scans ORDER BY id DESC LIMIT ?", (limit,))
        names = [c[0] for c in cur.description]
        return [dict(zip(names, row)) for row in cur.fetchall()]


def history_counts():
    with closing(db()) as con:
        counts = {"total": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for level, number in con.execute("SELECT final_level, COUNT(*) FROM scans GROUP BY final_level"):
            counts[level] = number
            counts["total"] += number
        return counts


def clear_history():
    with closing(db()) as con, con:
        con.execute("DELETE FROM scans")


def safe_cell(value):
    """Stop spreadsheet programs from running a URL that starts with = + - @ as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in "=+-@\t\r" else text


def history_csv():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["time", "source", "url", "rule_result", "rule_score", "ml_result", "ml_probability", "final_risk"])
    for r in reversed(history_rows(100000)):
        writer.writerow([safe_cell(r[k]) for k in ("ts", "source", "url", "rule_label", "rule_score",
                                                    "ml_label", "ml_prob", "final_level")])
    return out.getvalue().encode("utf-8")


# ---------------------------------------------------------------- analysis
def demo_files():
    if not os.path.isdir(DEMO_FOLDER):
        return []
    return sorted(f for f in os.listdir(DEMO_FOLDER) if f.lower().endswith(IMAGE_EXTENSIONS))


def combine(rules, ml):
    """Simple demo hybrid: both flag = HIGH, one flags = MEDIUM, none = LOW."""
    if rules is None:
        level = ml["risk_level"].upper()
    else:
        flags = int(rules["label"] == "Suspicious") + int(ml["label"] == "Phishing")
        level = {2: "HIGH", 1: "MEDIUM", 0: "LOW"}[flags]
    if level == "LOW":
        advice = "No warning signs found, but stay careful with links you did not expect."
    else:
        advice = "Do NOT open this link or enter any password, OTP or card details."
    return level, advice


def analyze(url, truth=None):
    result = {"url": url, "truth": truth, "has_rules": RULES is not None}
    ml = ML.analyze_url(url)
    if ml["label"] == "Not a URL":
        return {"error": "This does not look like a web address: " + url}
    rules = None
    if RULES is not None:
        try:
            rules = RULES.analyze_url(url)
        except ValueError as error:
            return {"error": str(error)}
    level, advice = combine(rules, ml)
    result["ml"] = {"label": ml["label"], "probability": ml["probability"], "model": ml["model_name"]}
    if rules is not None:
        result["rules"] = {
            "label": rules["label"], "score": rules["score"], "max_score": rules["max_score"],
            "triggered": [{"name": r["name"], "points": r["points"], "reason": r["reason"]}
                          for r in rules["triggered_rules"]],
        }
    result["final"] = {"level": level, "advice": advice}
    if truth:
        result["correct"] = (level != "LOW") == (truth == "malicious")
    return result


def scan_image_file(path, truth=None):
    try:
        url = decode_qr_image(path).strip()
    except (FileNotFoundError, ValueError):
        return {"error": "No readable QR code found in this picture. Try a clearer, larger, well-lit image."}
    return analyze(url, truth)


def read_csv(name):
    path = os.path.join(RESULTS_FOLDER, name)
    if not os.path.isfile(path):
        return []
    with open(path, newline="") as file:
        return list(csv.DictReader(file))


# ---------------------------------------------------------------- web server
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_bytes(self, data, content_type, status=200, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, status=200):
        self.send_bytes(json.dumps(obj).encode("utf-8"), "application/json", status)

    def send_file(self, folder, name):
        path = os.path.join(folder, os.path.basename(name))
        if not os.path.isfile(path):
            return self.send_bytes(b"not found", "text/plain", 404)
        with open(path, "rb") as file:
            self.send_bytes(file.read(), "image/png" if path.endswith(".png") else "application/octet-stream")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            self.send_bytes(PAGE.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/api/demo":
            self.send_json([{"name": f, "truth": "malicious" if "malicious" in f else "benign"} for f in demo_files()])
        elif path == "/api/scan_demo":
            name = os.path.basename(parse_qs(parsed.query).get("name", [""])[0])
            if name not in demo_files():
                return self.send_json({"error": "unknown demo image"}, 404)
            truth = "malicious" if "malicious" in name else "benign"
            result = scan_image_file(os.path.join(DEMO_FOLDER, name), truth)
            save_scan(result, "demo")
            self.send_json(result)
        elif path == "/api/metrics":
            self.send_json({"rules_vs_ml": read_csv("rules_vs_ml_vs_hybrid.csv"),
                            "models": read_csv("ml_model_comparison.csv"), "images": RESULT_IMAGES})
        elif path == "/api/history":
            self.send_json({"rows": history_rows(), "counts": history_counts(), "has_rules": RULES is not None})
        elif path == "/api/history.csv":
            self.send_bytes(history_csv(), "text/csv; charset=utf-8",
                            extra={"Content-Disposition": 'attachment; filename="scan_history.csv"'})
        elif path.startswith("/demo/") and os.path.basename(path) in demo_files():
            self.send_file(DEMO_FOLDER, path)
        elif path.startswith("/results/") and os.path.basename(path) in RESULT_IMAGES:
            self.send_file(RESULTS_FOLDER, path)
        else:
            self.send_bytes(b"not found", "text/plain", 404)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_UPLOAD:
            return self.send_json({"error": "File too large (max 10 MB)."}, 413)
        body = self.rfile.read(length)
        if path == "/api/scan_image":
            suffix = os.path.splitext(self.headers.get("X-Filename", "x.png"))[1].lower()
            source = self.headers.get("X-Source", "upload")
            source = source if source in SOURCES else "upload"
            if suffix not in IMAGE_EXTENSIONS:
                return self.send_json({"error": "Please choose a .png, .jpg, .jpeg, .bmp or .webp image."})
            handle, temp_path = tempfile.mkstemp(suffix=suffix)
            try:
                with os.fdopen(handle, "wb") as file:
                    file.write(body)
                result = scan_image_file(temp_path)
            finally:
                os.remove(temp_path)
            save_scan(result, source)
            self.send_json(result)
        elif path == "/api/scan_url":
            try:
                url = str(json.loads(body).get("url", "")).strip()
            except (ValueError, AttributeError):
                url = ""
            if not url:
                return self.send_json({"error": "Type a URL first."})
            result = analyze(url)
            save_scan(result, "typed")
            self.send_json(result)
        elif path == "/api/history/clear":
            clear_history()
            self.send_json({"ok": True})
        else:
            self.send_bytes(b"not found", "text/plain", 404)


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>QR Phishing Detector</title>
<style>
:root{--bg:#f4f6fb;--card:#fff;--ink:#1c2333;--muted:#6b7490;--line:#e1e5f0;--accent:#3b5bdb;
--good:#2b9348;--goodbg:#e6f6ea;--warn:#c27a00;--warnbg:#fff4de;--bad:#d62839;--badbg:#fde8ea}
@media (prefers-color-scheme:dark){:root{--bg:#10131c;--card:#181c28;--ink:#e8ebf5;--muted:#98a0ba;--line:#2a3042;--accent:#7b93ff;
--goodbg:#14301d;--warnbg:#3a2c0c;--badbg:#3d151a;--good:#59d37a;--warn:#f2b74a;--bad:#ff6b78}}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{padding:22px 28px 10px}h1{margin:0;font-size:24px}.sub{color:var(--muted);margin-top:4px}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.chip{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:4px 12px;font-size:13px}
nav{display:flex;gap:6px;padding:8px 28px 0;flex-wrap:wrap}nav button{border:0;background:none;padding:10px 16px;font-size:15px;color:var(--muted);cursor:pointer;border-bottom:3px solid transparent}
nav button.on{color:var(--accent);border-color:var(--accent);font-weight:600}
main{padding:16px 28px 40px;max-width:1200px;margin:auto}.grid{display:grid;grid-template-columns:380px 1fr;gap:18px}
@media(max-width:860px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:16px}
h2{font-size:15px;margin:0 0 10px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.btn{background:var(--accent);color:#fff;border:0;border-radius:9px;padding:10px 16px;font-size:15px;cursor:pointer}.btn.light{background:var(--bg);color:var(--ink);border:1px solid var(--line)}
.btn.red{background:var(--badbg);color:var(--bad);border:1px solid var(--bad)}.btn:disabled{opacity:.45;cursor:default}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.drop{border:2px dashed var(--line);border-radius:12px;padding:16px;text-align:center;color:var(--muted)}.drop.over{border-color:var(--accent);background:var(--bg)}
#preview{display:none;max-width:100%;max-height:230px;margin:12px auto 0;image-rendering:pixelated;border:1px solid var(--line);border-radius:8px;background:#fff;padding:6px}
.thumbs{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}.thumbs button{border:2px solid var(--line);border-radius:8px;background:#fff;padding:3px;cursor:pointer}
.thumbs button.on{border-color:var(--accent)}.thumbs img{width:100%;display:block;image-rendering:pixelated}.thumbs span{font-size:11px;color:#444}
input[type=text]{width:100%;padding:10px;border:1px solid var(--line);border-radius:9px;font-size:14px;background:var(--bg);color:var(--ink);margin-bottom:8px}
.step{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin-bottom:12px;opacity:0;transform:translateY(6px);transition:.35s}.step.show{opacity:1;transform:none}
.step .t{font-weight:600;margin-bottom:6px;display:flex;align-items:center;gap:8px}.num{background:var(--accent);color:#fff;border-radius:50%;width:22px;height:22px;display:inline-grid;place-items:center;font-size:12px}
.mono{font-family:Consolas,Menlo,monospace;word-break:break-all;background:var(--bg);padding:8px;border-radius:8px;font-size:14px}.note{color:var(--muted);font-size:13px;margin-top:6px}
.pill{display:inline-block;border-radius:16px;padding:3px 12px;font-weight:600;font-size:13px}.good{background:var(--goodbg);color:var(--good)}.warn{background:var(--warnbg);color:var(--warn)}.bad{background:var(--badbg);color:var(--bad)}
ul.rules{margin:8px 0 0;padding-left:18px;font-size:14px}.bar{height:12px;background:var(--line);border-radius:8px;overflow:hidden;margin-top:8px}.bar i{display:block;height:100%;width:0;transition:width .8s}
.final{text-align:center;padding:18px}.final .big{font-size:34px;font-weight:800;letter-spacing:.03em;border-radius:12px;padding:12px;margin-bottom:10px;display:block}
.empty{color:var(--muted);text-align:center;padding:60px 10px}.err{background:var(--badbg);color:var(--bad);padding:12px;border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:right}th:first-child,td:first-child{text-align:left}th{color:var(--muted);font-weight:600}
.imgs{display:flex;gap:14px;flex-wrap:wrap}.imgs img{max-width:100%;width:340px;background:#fff;border-radius:10px;border:1px solid var(--line)}
video{width:100%;border-radius:10px;background:#000;max-height:340px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:16px}.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px;text-align:center}
.stat b{display:block;font-size:26px}.stat span{color:var(--muted);font-size:13px}.scroll{overflow-x:auto}
td.l,th.l{text-align:left}td.url{max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:left;font-family:Consolas,Menlo,monospace;font-size:13px}
</style></head><body>
<header><h1>QR Code Phishing (Quishing) Detector</h1>
<div class="sub">Scan a QR code, read the link inside it as text (never opened), and judge it with rules and machine learning.</div>
<div class="chips"><span class="chip">QR image</span><span class="chip">&rarr; URL</span><span class="chip">&rarr; Rules (Member 1)</span><span class="chip">+ ML model (Member 2)</span><span class="chip">&rarr; Risk level</span><span class="chip">&rarr; History</span></div></header>
<nav><button id="tab1" class="on" onclick="tab(1)">Scan</button><button id="tab2" onclick="tab(2)">Camera</button><button id="tab3" onclick="tab(3)">History</button><button id="tab4" onclick="tab(4)">Model results</button></nav>
<main>
<section id="p1"><div class="grid">
<div>
 <div class="card"><h2>1. Choose a QR code</h2>
  <div class="drop" id="drop">Drop a QR image here<br><br><button class="btn" onclick="document.getElementById('file').click()">Choose image&hellip;</button>
  <input type="file" id="file" accept="image/*" hidden></div>
  <img id="preview" alt="QR preview"></div>
 <div class="card"><h2>Demo QR codes (unseen test data)</h2><div class="thumbs" id="thumbs"></div>
  <div class="note">Real mistakes are included on purpose. The true label is shown after each scan.</div></div>
 <div class="card"><h2>Or type a URL</h2><input type="text" id="urlbox" placeholder="http://paypal-login.example.xyz/verify">
  <button class="btn light" onclick="scanUrl()">Check URL</button></div>
</div>
<div id="out"><div class="card empty">Pick a QR code to start the scan.</div></div>
</div></section>
<section id="p2" hidden><div class="grid">
 <div class="card"><h2>Live camera</h2><video id="cam" playsinline muted></video>
  <div class="row" style="margin-top:10px"><button class="btn" id="camstart" onclick="camStart()">Start camera</button>
  <button class="btn light" id="camstop" onclick="camStop()" hidden>Stop camera</button>
  <button class="btn" id="capture" onclick="camScan(true)" disabled>Capture &amp; scan</button>
  <label><input type="checkbox" id="auto" disabled> Auto-scan</label></div>
  <div class="note" id="cammsg">Allow camera access when the browser asks. The picture is analysed on this computer only.</div></div>
 <div id="camout"><div class="card empty">Start the camera and hold a QR code in front of it.</div></div>
</div></section>
<section id="p3" hidden>
 <div class="stats"><div class="stat"><b id="s_total">0</b><span>scans</span></div><div class="stat"><b id="s_high" style="color:var(--bad)">0</b><span>high risk</span></div>
  <div class="stat"><b id="s_med" style="color:var(--warn)">0</b><span>medium risk</span></div><div class="stat"><b id="s_low" style="color:var(--good)">0</b><span>low risk</span></div></div>
 <div class="card"><div class="row" style="margin-bottom:12px"><button class="btn light" onclick="loadHistory()">Refresh</button>
  <a class="btn light" href="/api/history.csv" style="text-decoration:none">Download CSV</a>
  <button class="btn red" onclick="clearHistory()">Clear history</button></div>
  <div class="scroll" id="hist"></div></div>
</section>
<section id="p4" hidden>
 <div class="card"><h2>Rules vs machine learning vs hybrid (150 unseen test URLs)</h2><div id="t1"></div></div>
 <div class="card"><h2>The two ML models (test set)</h2><div id="t2"></div></div>
 <div class="card"><h2>Charts</h2><div class="imgs" id="imgs"></div></div>
</section></main>
<script>
const $=id=>document.getElementById(id);
function tab(n){for(let i=1;i<=4;i++){$('p'+i).hidden=i!=n;$('tab'+i).className=i==n?'on':''}
 if(n!=2)camStop();if(n==3)loadHistory();if(n==4)loadMetrics()}
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=text;return e}
function pillClass(v){return v=='Safe'||v=='Benign'||v=='LOW'?'good':(v=='MEDIUM'?'warn':'bad')}
function step(n,title){const s=el('div','step');const t=el('div','t');t.append(el('span','num',n),el('span','',title));s.append(t);return s}
function render(d,out){
 out=out||$('out');out.innerHTML='';
 if(d.error){const c=el('div','card');c.append(el('div','err',d.error));out.append(c);return}
 const card=el('div','card');out.append(card);const steps=[];let fill=null;
 let s=step(1,'Decode the QR code');s.append(el('div','mono',d.url),el('div','note','The link is only read as text. It is never opened.'));steps.push(s);
 if(d.rules){s=step(2,'Rule-based detector (Member 1)');
  const row=el('div');row.append(el('span','pill '+pillClass(d.rules.label),d.rules.label),el('span','note','  score '+d.rules.score+' / '+d.rules.max_score));s.append(row);
  const ul=el('ul','rules');if(!d.rules.triggered.length)ul.append(el('li','','No rule triggered.'));
  d.rules.triggered.forEach(r=>{const li=el('li','',r.name+' (+'+r.points+')');li.title=r.reason;ul.append(li)});s.append(ul);
  if(d.rules.triggered.length)s.append(el('div','note','Hover a rule to see the reason.'));steps.push(s)}
 s=step(d.rules?3:2,'Machine-learning detector (Member 2)');const p=Math.round(d.ml.probability*100);
 const row=el('div');row.append(el('span','pill '+(d.ml.label=='Phishing'?'bad':'good'),d.ml.label),el('span','note','  '+p+'% chance of phishing ('+d.ml.model+')'));s.append(row);
 const bar=el('div','bar');fill=el('i');fill.style.background=p>=80?'var(--bad)':(p>=50?'var(--warn)':'var(--good)');bar.append(fill);s.append(bar);steps.push(s);
 s=step(d.rules?4:3,'Final decision');s.className+=' final';s.append(el('div','big pill '+pillClass(d.final.level),d.final.level+' RISK'),el('div','',d.final.advice));
 if(d.truth){const g=el('div','note','True label: '+d.truth.toUpperCase()+'  \u2192  '+(d.correct?'correct':'WRONG (a real model mistake, shown on purpose)'));g.style.marginTop='10px';g.style.fontWeight='600';g.style.color=d.correct?'var(--good)':'var(--bad)';s.append(g)}
 steps.push(s);
 steps.forEach((x,i)=>{card.append(x);setTimeout(()=>{x.classList.add('show');if(x.contains(fill))setTimeout(()=>fill.style.width=p+'%',100)},i*550)});
}
async function post(url,body,headers){const r=await fetch(url,{method:'POST',body,headers});return r.json()}
function busy(){$('out').innerHTML='<div class="card empty">Analysing&hellip;</div>'}
async function scanFile(f){busy();$('preview').src=URL.createObjectURL(f);$('preview').style.display='block';clearOn();
 render(await post('/api/scan_image',f,{'X-Filename':f.name,'X-Source':'upload'}))}
async function scanUrl(){const v=$('urlbox').value;busy();clearOn();$('preview').style.display='none';render(await post('/api/scan_url',JSON.stringify({url:v}),{}))}
function clearOn(){document.querySelectorAll('.thumbs button').forEach(b=>b.className='')}
async function scanDemo(name,btn){busy();clearOn();btn.className='on';$('preview').src='/demo/'+name;$('preview').style.display='block';
 render(await (await fetch('/api/scan_demo?name='+encodeURIComponent(name))).json())}
$('file').onchange=e=>{if(e.target.files[0])scanFile(e.target.files[0])};
const drop=$('drop');['dragover','dragenter'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.add('over')}));
['dragleave','drop'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.remove('over')}));
drop.addEventListener('drop',e=>{if(e.dataTransfer.files[0])scanFile(e.dataTransfer.files[0])});
$('urlbox').addEventListener('keydown',e=>{if(e.key=='Enter')scanUrl()});
fetch('/api/demo').then(r=>r.json()).then(list=>{list.forEach((d,i)=>{const b=el('button');const im=el('img');im.src='/demo/'+d.name;im.alt='demo QR '+(i+1);
 b.append(im,el('span','','#'+(i+1)));b.onclick=()=>scanDemo(d.name,b);$('thumbs').append(b)})});
/* ---------- camera ---------- */
let stream=null,timer=null,busyCam=false;
function camMsg(t){$('cammsg').textContent=t}
async function camStart(){
 if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){camMsg('This browser cannot use the camera here. Use the Scan tab to upload an image instead.');return}
 try{stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'},audio:false})}
 catch(e){camMsg('Camera not available: '+(e.message||e.name)+'. You can still upload an image in the Scan tab.');return}
 const v=$('cam');v.srcObject=stream;await v.play();
 $('camstart').hidden=true;$('camstop').hidden=false;$('capture').disabled=false;$('auto').disabled=false;camMsg('Hold a QR code in front of the camera, then press Capture & scan or tick Auto-scan.')}
function camStop(){if(timer){clearInterval(timer);timer=null}$('auto').checked=false;
 if(stream){stream.getTracks().forEach(t=>t.stop());stream=null}$('cam').srcObject=null;
 $('camstart').hidden=false;$('camstop').hidden=true;$('capture').disabled=true;$('auto').disabled=true}
function grab(){const v=$('cam');if(!v.videoWidth)return Promise.resolve(null);const c=document.createElement('canvas');c.width=v.videoWidth;c.height=v.videoHeight;
 c.getContext('2d').drawImage(v,0,0);return new Promise(r=>c.toBlob(r,'image/jpeg',0.92))}
async function camScan(manual){if(busyCam)return;busyCam=true;
 try{const b=await grab();if(!b){camMsg('Camera is not ready yet.');return}
  const d=await post('/api/scan_image',b,{'X-Filename':'frame.jpg','X-Source':'camera'});
  if(d.error){camMsg(manual?d.error:'Looking for a QR code\u2026');return}
  camMsg('QR code found. Scan saved to History.');
  if(timer){clearInterval(timer);timer=null;$('auto').checked=false}
  render(d,$('camout'))}
 finally{busyCam=false}}
$('auto').onchange=e=>{if(timer){clearInterval(timer);timer=null}if(e.target.checked){camMsg('Looking for a QR code\u2026');timer=setInterval(()=>camScan(false),1200)}};
/* ---------- history ---------- */
async function loadHistory(){const h=await (await fetch('/api/history')).json();
 $('s_total').textContent=h.counts.total;$('s_high').textContent=h.counts.HIGH;$('s_med').textContent=h.counts.MEDIUM;$('s_low').textContent=h.counts.LOW;
 const box=$('hist');box.innerHTML='';
 if(!h.rows.length){box.append(el('div','empty','No scans yet. Scan a QR code and it will appear here.'));return}
 const t=el('table'),hr=el('tr');['Time','Source','URL','Rules','ML','Risk'].forEach((n,i)=>hr.append(el('th',i<3?'l':'',n)));t.append(hr);
 h.rows.forEach(r=>{const tr=el('tr');tr.append(el('td','l',r.ts),el('td','l',r.source));const u=el('td','url',r.url);u.title=r.url;tr.append(u);
  const a=el('td');if(r.rule_label){a.append(el('span','pill '+pillClass(r.rule_label),r.rule_label))}else{a.textContent='-'}
  const m=el('td');m.append(el('span','pill '+(r.ml_label=='Phishing'?'bad':'good'),Math.round(r.ml_prob*100)+'% '+r.ml_label));
  const f=el('td');f.append(el('span','pill '+pillClass(r.final_level),r.final_level));tr.append(a,m,f);t.append(tr)});
 box.append(t)}
async function clearHistory(){if(!confirm('Delete all saved scans?'))return;await post('/api/history/clear','',{});loadHistory()}
/* ---------- model results ---------- */
function table(rows,cols,names){const t=el('table');const h=el('tr');names.forEach(n=>h.append(el('th','',n)));t.append(h);
 rows.forEach(r=>{const tr=el('tr');cols.forEach((c,i)=>{let v=r[c]||'';if(i>0&&!isNaN(v)&&v!=='')v=Number(v).toFixed(3);tr.append(el('td','',v))});t.append(tr)});return t}
let loaded=false;
async function loadMetrics(){if(loaded)return;loaded=true;const m=await (await fetch('/api/metrics')).json();
 const nice={rules_only:'Rules only',ml_only:'Machine learning only',hybrid_rules_OR_ml:'Hybrid (rules OR ML)'};
 m.rules_vs_ml.forEach(r=>{r['']=nice[r['']]||r['']});
 $('t1').append(m.rules_vs_ml.length?table(m.rules_vs_ml,['','accuracy','precision','recall','f1'],['Method','Accuracy','Precision','Recall','F1']):el('div','note','Run tools/evaluate_rules_vs_ml.py to fill this table.'));
 $('t2').append(table(m.models,['','accuracy','precision','recall','f1'],['Model','Accuracy','Precision','Recall','F1']));
 m.images.forEach(n=>{const i=el('img');i.src='/results/'+n;i.alt=n;$('imgs').append(i)})}
</script></body></html>"""


def main():
    server = None
    port = PORT
    while server is None and port < PORT + 20:
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        except OSError:
            port += 1
    if server is None:
        raise SystemExit("Could not start the local server (ports {}-{} busy).".format(PORT, PORT + 19))
    url = "http://127.0.0.1:{}".format(port)
    print("QR phishing detector is running at", url)
    print("Rule detector:", "on" if RULES else "off (ML only)", "| Scan history:", DB_PATH)
    print("Press Ctrl+C to stop.")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
