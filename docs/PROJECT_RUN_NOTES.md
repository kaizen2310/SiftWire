# SafeBrowse Project Run Notes

This file is a quick memory guide for returning to this project later.

Actual project folder:

```powershell
C:\Users\shree\projects\safebrowse
```

## What This Project Does

This project is a browser protection system that combines:

- Tshark packet capture
- Python Flask backend
- NFStream feature extraction
- XGBoost ML classification
- Chrome extension blocking rules

End-to-end flow:

```text
Chrome extension
-> Tshark service starts packet capture
-> .pcap files are saved in flow_captures
-> AI backend watches flow_captures
-> NFStream converts packet captures into flow features
-> XGBoost model predicts safe/unsafe traffic
-> Backend exposes safe/unsafe APIs
-> Chrome extension polls backend
-> Extension blocks unsafe domains/IPs
```

## Main Files

```text
ai_whole_pipeline.py
```

Main AI backend. Runs on:

```text
http://127.0.0.1:5001
```

It watches captures, processes PCAP files, runs predictions, and exposes APIs.

```text
tshark_service.py
```

Capture control backend. Runs on:

```text
http://127.0.0.1:5000
```

It starts and stops Tshark.

```text
final_tskark_extension/
```

Chrome extension. It starts capture, polls safe/unsafe APIs, and blocks unsafe URLs.

```text
model_nfstream_features.json
```

The active XGBoost model.

```text
retrain_model.py
```

Retraining script.

```text
bridge_sender.py
```

Optional script to send detected URLs to the deployed website.

## File And Folder Map

Use this section as a tour of what each project item is for.

### Runtime-Critical Files

```text
ai_whole_pipeline.py
```

Main AI pipeline. Starts the Flask API on port `5001`, watches `flow_captures`, runs NFStream, loads the XGBoost model, predicts safe/unsafe flows, writes `alerts.csv` and `safe.csv`, exposes extension APIs, and starts background model reload/retraining threads.

```text
tshark_service.py
```

Local capture service. Starts Flask on port `5000` and exposes `/start_capture`, `/stop_capture`, and `/status`. It runs Tshark for 60-second capture chunks and saves PCAP files into `flow_captures`.

```text
model_nfstream_features.json
```

Active XGBoost model used by `ai_whole_pipeline.py`. This is the model currently loaded for traffic classification.

```text
model_nfstream_features_previous.json
```

Backup/previous version of the NFStream XGBoost model. Useful if retraining creates a bad model.

```text
retrain_model.py
```

Retrains the XGBoost model using historical CICIDS2017 data plus staged new labeled data from `training_data`. Saves a new `model_nfstream_features.json`.

```text
bridge_sender.py
```

Optional bridge. Reads local safe/unsafe URLs from `http://127.0.0.1:5001` and sends them to the deployed website API at `webguard-ofao.onrender.com`.

### Chrome Extension Folder

```text
final_tskark_extension/
```

Chrome extension source folder. Load this folder through `chrome://extensions/` using "Load unpacked".

Inside it:

```text
manifest.json
```

Chrome Manifest V3 configuration. Declares permissions, background service worker, popup, icons, host permissions, and declarative net request rules.

```text
background.js
```

Main extension logic. Fetches malicious feeds, polls the local backend, receives capture commands from the popup, sends parent-domain/IP mappings to the backend, and applies dynamic blocking rules.

```text
popup.html
```

Popup UI shown when clicking the extension icon.

```text
popup.js
```

Popup behavior. Handles SafeBrowse toggle, Start Capture button, Stop Capture button, and status display.

```text
blocked.html
```

Page shown when the extension redirects a blocked site.

```text
blocked.js
```

JavaScript for the blocked page, such as bypass/navigation behavior.

```text
rules.json
```

Static declarativeNetRequest rules file. Currently tiny/empty; most rules are generated dynamically by `background.js`.

```text
icon.png
```

Extension icon.

```text
_metadata/
```

Chrome-generated extension metadata. Not important for understanding project logic.

### Runtime Data Folders

```text
flow_captures/
```

Where Tshark writes new `.pcap` files. `ai_whole_pipeline.py` watches this folder.

```text
flow_captures/processed/
```

Where successfully processed PCAP files are moved after NFStream extraction and model prediction.

```text
cicflow_output/
```

Despite the name, the current pipeline writes NFStream-derived CSV output here. Important files include `merged_output.csv` and `.processed` markers.

```text
logs/
```

Runtime logs. The most useful current log is `last_nfstream.log`, which shows whether flows were extracted from a PCAP.

```text
parent/
```

JSON mapping files from parent domain to source IPs. The extension creates these by posting to `/parent`. Example: `youtube.com.json` maps YouTube-related hostnames/IPs.

```text
training_data/
```

Stored training batches and staged newly labeled data. The scheduler/retraining flow uses this folder.

```text
training_data/staging/
```

Temporary holding area for newly labeled flow CSVs before retraining.

### Datasets And Models

```text
CICIDS2017/
```

Historical training dataset folder. Contains large CICIDS2017 CSV files used by `retrain_model.py`.

Files such as:

```text
Monday-WorkingHours.pcap_ISCX.csv
Tuesday-WorkingHours.pcap_ISCX.csv
Wednesday-workingHours.pcap_ISCX.csv
Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

are historical labeled traffic datasets.

```text
CICIDS2017/web_safety_model.joblib
CICIDS2017/previous_model.joblib
```

Older joblib model artifacts. The current pipeline mainly uses `model_nfstream_features.json` at project root.

```text
model_152_features.json
```

Older/larger XGBoost model artifact, likely from a previous 152-feature approach. Not the current runtime model.

### PCAP Samples

```text
psap/
```

Sample packet capture files for testing and experiments.

Examples:

```text
sample.pcapng
packet.pcap
data_1.pcap
data_2.pcap
```

These can be useful for manual NFStream/model testing without live capture.

### Logs And Output Files

```text
alerts.csv
```

Persistent log of unsafe/attack predictions. Used to reload blocked domains/IPs when the backend starts.

```text
safe.csv
```

Persistent log of benign/safe predictions. Used to reload safe domains/IPs when the backend starts.

```text
nfstream_test_output.csv
```

Saved NFStream test output from prior experiments.

```text
comparison_results.json
comparison_results.txt
```

Outputs from model/feature comparison experiments.

```text
result.txt
```

Small result/output artifact from earlier testing.

```text
error_log.txt
startup_error.log
repro_log.txt
retrain_error.log
retrain_run.log
retrain_stdout.log
```

Debug/reproduction/retraining logs from previous runs. Useful for troubleshooting, but not required to start the project.

### Experiment And Helper Scripts

```text
train_nfstream_comparison.py
```

Experiment script for comparing/training NFStream-based feature models.

```text
train_comparison_simple.py
```

Simpler training/comparison experiment script.

```text
test_labeling.py
```

Test script for labeling logic. Uses dummy CSV data.

```text
test_dummy.csv
test_dummy.labeled.csv
```

Small test input/output files for `test_labeling.py`.

```text
reproduce_issue.py
```

Debug script used to reproduce a previous issue.

```text
cross_probe.py
```

Small probing/debug helper. Not part of the normal run path.

```text
patch_pipeline.py
fix_returns.py
```

Patch/helper scripts from previous development work. Not part of the normal run path.

```text
ml_sender.py
```

Standalone test sender for posting unsafe URL examples to the deployed website API. Similar purpose to `bridge_sender.py`, but simpler/test-oriented.

### Notebooks And Docs

```text
Xboost_train.ipynb
model_1.ipynb
new.ipynb
```

Jupyter notebooks for experimentation/training.

```text
README.md
```

Original project README. Some path information may be outdated.

```text
END_TO_END_SETUP.md
```

Detailed setup guide created during this setup session.

```text
PROJECT_RUN_NOTES.md
```

This file. Use it as the first reference when returning to the project.

```text
IEEE_Project_Paper.md
```

Project paper/report draft.

### Environment And Tooling Folders

```text
.venv/
```

Python virtual environment. Activate before running scripts.

```text
.git/
```

Git repository metadata.

```text
.gitignore
```

Git ignore rules.

```text
.vscode/
```

VS Code settings.

```text
.ipynb_checkpoints/
```

Jupyter notebook checkpoint files.

```text
__pycache__/
```

Python bytecode cache. Safe to ignore.

```text
tcpdump.exe
```

Windows tcpdump executable. Not currently the main capture tool; Tshark is used instead.

## Required Software

Install:

- Python 3.10 or 3.11
- Wireshark with Tshark
- Npcap
- Google Chrome

Check Tshark:

```powershell
where tshark
tshark --version
tshark -D
```

If `where tshark` does not work, use the full path:

```text
C:\Program Files\Wireshark\tshark.exe
```

## Python Environment

From the project folder:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
```

If the venv does not exist:

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install flask flask-cors pandas numpy joblib xgboost scikit-learn requests nfstream
```

Validate:

```powershell
python --version
python -c "import flask, flask_cors, pandas, numpy, joblib, xgboost, sklearn, requests, nfstream; print('deps ok')"
```

## Important Path Settings

The code should point to:

```text
C:\Users\shree\projects\safebrowse
```

Check for old paths:

```powershell
rg "D:\\cp|D:\\wireshark|C:\\Users\\Lenovo" .
```

Expected important settings:

```python
BASE_DIR = r"C:\Users\shree\projects\safebrowse"
```

In `tshark_service.py`:

```python
iface = "Wi-Fi"
save_dir = r"C:\Users\shree\projects\safebrowse\flow_captures"
```

Tshark command should use either:

```python
r"C:\Program Files\Wireshark\tshark.exe"
```

or:

```python
"tshark"
```

## Daily Run Order

Open terminal 1:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python ai_whole_pipeline.py
```

Open terminal 2:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python tshark_service.py
```

Then open Chrome:

```text
chrome://extensions/
```

Reload the extension:

```text
Tshark SafeBrowse Shield
```

Then open the extension popup and click:

```text
Start Capture
```

## Health Checks

AI backend:

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5001/status
```

Tshark service:

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5000/status
```

Unsafe URLs:

```powershell
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5001/unsafe_urls).Content
```

Safe URLs:

```powershell
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5001/safe_urls).Content
```

Start capture manually:

```powershell
Invoke-WebRequest -UseBasicParsing -Method POST http://127.0.0.1:5000/start_capture
```

Stop capture manually:

```powershell
Invoke-WebRequest -UseBasicParsing -Method POST http://127.0.0.1:5000/stop_capture
```

Check captures:

```powershell
dir flow_captures
dir flow_captures\processed
dir cicflow_output
dir logs
```

## Confirmed Working Status

These were confirmed working:

- AI backend on port `5001`
- Tshark service on port `5000`
- Tshark capture writing `.pcap` files
- NFStream extracting flows
- Backend returning safe and unsafe URL APIs
- Chrome extension blocking unsafe domains

Example unsafe API shape:

```json
{"unsafe_urls":["chatgpt.com","grok.com"]}
```

Example safe API shape:

```json
{"safe_urls":["accounts.google.com","accounts.youtube.com"]}
```

The extension expects exactly these keys:

```text
unsafe_urls
safe_urls
unsafe_ips
safe_ips
```

## Chrome Extension Notes

The extension does three main things:

1. Starts capture by calling:

```text
POST http://127.0.0.1:5000/start_capture
```

2. Sends domain/IP mappings to:

```text
POST http://127.0.0.1:5001/parent
```

3. Polls backend results:

```text
GET http://127.0.0.1:5001/unsafe_urls
GET http://127.0.0.1:5001/safe_urls
GET http://127.0.0.1:5001/unsafe_ips
GET http://127.0.0.1:5001/safe_ips
```

Then it applies Chrome `declarativeNetRequest` blocking rules.

## Why Normal Website Blocking Works

Blocking works when the backend returns domains like:

```text
grok.com
chatgpt.com
```

The extension converts those into browser blocking rules.

If a site is in `unsafe_urls`, the extension should redirect/block it after polling.

## Why YouTube Ads Are Not Blocked Reliably

YouTube ads are different from normal ads.

The extension currently blocks simple ad/tracker domains such as:

```text
doubleclick.net
googlesyndication.com
google-analytics.com
popads.net
propellerads.com
```

That can work on many websites, but YouTube ads are often delivered through the same infrastructure as real YouTube videos, including:

```text
youtube.com
googlevideo.com
ytimg.com
doubleclick.net
googleads.g.doubleclick.net
```

The hard part:

```text
If you block too much googlevideo.com traffic, normal YouTube videos may break.
```

Also, Chrome Manifest V3 extensions use `declarativeNetRequest`, which is more limited than old-style ad blockers.

This project can block:

- malicious domains
- known phishing URLs
- simple ad/tracker domains
- ML-detected unsafe domains/IPs

It does not yet reliably block:

- YouTube in-stream video ads
- YouTube sponsored segments
- ads served from the same infrastructure as real videos

Best future approach for YouTube ads:

1. Add a YouTube-specific content script.
2. Detect and click "Skip Ad" buttons.
3. Hide obvious ad containers.
4. Avoid blocking all `googlevideo.com`.

## Known Backend Fixes Already Made

The backend was adjusted so:

- `/safe_urls` returns `{"safe_urls": [...]}`
- unsafe and safe sets are filtered against conflicts
- `https://grok.com/`, `http://grok.com`, and `grok.com` normalize to `grok.com`

This matters because the extension expects `safe_urls`, not `safe_parents`.

## Known Issues / Future Improvements

### 1. YouTube Ad Blocking

Needs a content-script approach. Network-only blocking is risky.

### 2. Model Quality

If popular websites are marked unsafe, the model or training data may need improvement.

Example:

```text
chatgpt.com
grok.com
```

These may be intentionally blocked during testing, but in a real security product they should not be false positives.

### 3. Model Reloader

Check `ModelReloader` in `ai_whole_pipeline.py`.

If it uses:

```python
joblib.load(MODEL_PATH)
```

for `model_nfstream_features.json`, that is wrong.

XGBoost JSON should reload using:

```python
from xgboost import XGBClassifier

new_model = XGBClassifier()
new_model.load_model(MODEL_PATH)
```

### 4. `/last_cicflow_log`

The project now uses NFStream, but some old code may still mention CICFlow logs.

The useful current log is:

```text
logs\last_nfstream.log
```

## Troubleshooting

### Server gives "Not Found"

This is normal if you open:

```text
http://127.0.0.1:5000/
http://127.0.0.1:5001/
```

Use:

```text
http://127.0.0.1:5000/status
http://127.0.0.1:5001/status
```

### Cannot connect to backend

Restart:

```powershell
python ai_whole_pipeline.py
```

### Cannot connect to Tshark service

Restart:

```powershell
python tshark_service.py
```

### Capture says started but no PCAP appears

Check:

```powershell
where tshark
tshark -D
```

Also run PowerShell as Administrator.

### Extension does not block

Check:

```powershell
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5001/unsafe_urls).Content
```

Then reload the Chrome extension from:

```text
chrome://extensions/
```

### PowerShell shows script execution warning

Use:

```powershell
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:5001/status
```

## Quick Success Checklist

The project is working if:

- `5001/status` returns `200`
- `5000/status` returns `200`
- `5000/status` says `"running":true` after Start Capture
- `.pcap` files appear in `flow_captures`
- processed captures move to `flow_captures\processed`
- `logs\last_nfstream.log` says flows were extracted
- `/unsafe_urls` returns JSON
- `/safe_urls` returns JSON
- extension blocks domains from `/unsafe_urls`
