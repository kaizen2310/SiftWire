# SafeBrowse End-to-End Setup Guide

This guide is for setting up the extracted/renamed project folder from scratch on Windows.

Example project folder used below:

```powershell
C:\Users\shree\projects\safebrowse
```

If your folder path is different, replace it everywhere in this guide.

## 1. What This Project Runs

The project has three main runtime parts:

1. `ai_whole_pipeline.py`
   - Runs the AI/ML backend on `http://127.0.0.1:5001`
   - Watches `flow_captures/` for `.pcap` files
   - Converts packet captures into NFStream features
   - Uses `model_nfstream_features.json` to classify traffic
   - Exposes safe/unsafe URL and IP APIs for the Chrome extension

2. `tshark_service.py`
   - Runs a local capture-control server on `http://127.0.0.1:5000`
   - Starts/stops Tshark
   - Writes `.pcap` files into `flow_captures/`

3. `final_tskark_extension/`
   - Chrome extension
   - Starts/stops capture by calling `tshark_service.py`
   - Sends parent-domain/source-IP mappings to `ai_whole_pipeline.py`
   - Polls unsafe/safe URLs and applies Chrome blocking rules

Optional:

4. `bridge_sender.py`
   - Sends detected safe/unsafe URLs from local backend to the deployed website:
     `https://webguard-ofao.onrender.com`

## 2. Required Software

Install these before running the project:

- Python 3.10 or 3.11
- Wireshark with Tshark
- Google Chrome
- Git Bash or PowerShell

Python 3.10 or 3.11 is recommended. Python 3.14 may cause dependency issues with packet/ML libraries.

Check Python:

```powershell
python --version
```

Check Tshark:

```powershell
where tshark
```

If `where tshark` does not find anything, the usual Windows path is:

```text
C:\Program Files\Wireshark\tshark.exe
```

You can either add Wireshark to PATH or use that full path in `tshark_service.py`.

## 3. Open The Project

```powershell
cd C:\Users\shree\projects\safebrowse
```

Confirm the expected files exist:

```powershell
dir ai_whole_pipeline.py
dir tshark_service.py
dir retrain_model.py
dir model_nfstream_features.json
dir final_tskark_extension
```

## 4. Fix Hardcoded Paths

This is the most important step after extracting/renaming the zip.

Search for old paths:

```powershell
rg "D:\\cp|D:\\wireshark|C:\\Users\\Lenovo" .
```

If matches are printed, update them.

### 4.1 Fix `ai_whole_pipeline.py`

Find the config section near the top.

Replace the current hardcoded `D:\cp\...` paths with this pattern:

```python
BASE_DIR = r"C:\Users\shree\projects\safebrowse"

FLOW_CAPTURE_DIR = os.path.join(BASE_DIR, "flow_captures")
PROCESSED_DIR = os.path.join(FLOW_CAPTURE_DIR, "processed")
CSV_OUTPUT_DIR = os.path.join(BASE_DIR, "cicflow_output")
LOG_DIR = os.path.join(BASE_DIR, "logs")
PARENT_DIR = os.path.join(BASE_DIR, "parent")
ALERTS_CSV = os.path.join(BASE_DIR, "alerts.csv")
SAFE_CSV = os.path.join(BASE_DIR, "safe.csv")
TRAINING_DATA_DIR = os.path.join(BASE_DIR, "training_data")
STAGING_DIR = os.path.join(TRAINING_DATA_DIR, "staging")
MODEL_PATH = os.path.join(BASE_DIR, "model_nfstream_features.json")
```

Keep the existing `import os`; it is already present.

### 4.2 Fix `retrain_model.py`

Change:

```python
BASE_DIR = r"D:\cp"
```

to:

```python
BASE_DIR = r"C:\Users\shree\projects\safebrowse"
```

### 4.3 Fix `tshark_service.py`

Change:

```python
save_dir = r"D:\cp\flow_captures"
```

to:

```python
save_dir = r"C:\Users\shree\projects\safebrowse\flow_captures"
```

Then change the Tshark executable path.

If `where tshark` works, use:

```python
"tshark"
```

If not, use the full path:

```python
r"C:\Program Files\Wireshark\tshark.exe"
```

The command block should look like:

```python
cmd = [
    r"C:\Program Files\Wireshark\tshark.exe",
    "-i", iface,
    "-a", "duration:60",
    "-w", output_file
]
```

### 4.4 Check Capture Interface

List available interfaces:

```powershell
tshark -D
```

Example output might include:

```text
1. \Device\NPF_{...} (Wi-Fi)
2. \Device\NPF_{...} (Ethernet)
```

In `tshark_service.py`, update:

```python
iface = "Wi-Fi"
```

Use the interface name or number that works on your machine.

Examples:

```python
iface = "Wi-Fi"
```

or:

```python
iface = "1"
```

## 5. Create Python Virtual Environment

From the project folder:

```powershell
cd C:\Users\shree\projects\safebrowse
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If Python 3.11 is not installed:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Then activate again:

```powershell
.\.venv\Scripts\Activate.ps1
```

## 6. Install Python Dependencies

```powershell
python -m pip install --upgrade pip
pip install flask flask-cors pandas numpy joblib xgboost scikit-learn requests nfstream
```

Validate imports:

```powershell
python -c "import flask, flask_cors, pandas, numpy, joblib, xgboost, sklearn, requests, nfstream; print('deps ok')"
```

If `nfstream` fails to install, use Python 3.10 or 3.11 instead of a newer Python version.

## 7. Validate The Model

Check the model file:

```powershell
dir model_nfstream_features.json
```

Test model loading:

```powershell
python -c "from xgboost import XGBClassifier; m=XGBClassifier(); m.load_model('model_nfstream_features.json'); print('model ok')"
```

## 8. Run The AI Backend

Open terminal 1:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python ai_whole_pipeline.py
```

Expected:

```text
Flask API started on http://127.0.0.1:5001
```

Test from terminal 2:

```powershell
Invoke-WebRequest http://127.0.0.1:5001/status
```

Useful backend endpoints:

```text
http://127.0.0.1:5001/status
http://127.0.0.1:5001/unsafe_urls
http://127.0.0.1:5001/safe_urls
http://127.0.0.1:5001/unsafe_ips
http://127.0.0.1:5001/safe_ips
http://127.0.0.1:5001/alerts
http://127.0.0.1:5001/parent_mappings
```

## 9. Run The Tshark Service

Open terminal 2:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python tshark_service.py
```

Expected:

```text
Tshark service running on http://127.0.0.1:5000
```

Test:

```powershell
Invoke-WebRequest http://127.0.0.1:5000/status
```

## 10. Test Capture Without Chrome First

Start capture:

```powershell
Invoke-WebRequest -Method POST http://127.0.0.1:5000/start_capture
```

Wait 60 to 70 seconds.

Check for `.pcap` files:

```powershell
dir flow_captures
```

Stop capture:

```powershell
Invoke-WebRequest -Method POST http://127.0.0.1:5000/stop_capture
```

The AI backend should automatically detect the new `.pcap`, process it, and move it to:

```text
flow_captures\processed
```

Check backend results:

```powershell
Invoke-WebRequest http://127.0.0.1:5001/safe_urls
Invoke-WebRequest http://127.0.0.1:5001/unsafe_urls
Invoke-WebRequest http://127.0.0.1:5001/alerts
```

## 11. Load The Chrome Extension

Open Chrome:

```text
chrome://extensions/
```

Then:

1. Enable Developer mode
2. Click Load unpacked
3. Select:

```text
C:\Users\shree\projects\safebrowse\final_tskark_extension
```

Click the extension icon and press:

```text
Start Capture
```

Expected flow:

```text
Chrome extension
-> POST /start_capture on port 5000
-> Tshark writes PCAP files
-> AI backend processes PCAP files
-> AI backend updates safe/unsafe APIs
-> Extension polls port 5001
-> Extension applies Chrome blocking rules
```

## 12. Optional: Run Bridge Sender

Only run this if you want to send local detections to the deployed website.

Open terminal 3:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python bridge_sender.py
```

It reads from:

```text
http://127.0.0.1:5001
```

and sends to:

```text
https://webguard-ofao.onrender.com
```

## 13. Daily Run Order

After setup is complete, start the project like this:

Terminal 1:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python ai_whole_pipeline.py
```

Terminal 2:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python tshark_service.py
```

Chrome:

```text
Open extension popup -> Start Capture
```

Optional terminal 3:

```powershell
cd C:\Users\shree\projects\safebrowse
.\.venv\Scripts\Activate.ps1
python bridge_sender.py
```

## 14. Known Code Issues To Fix

These are not setup steps, but they may break advanced flows.

### 14.1 Model Reloader Bug

`ai_whole_pipeline.py` loads the model initially with:

```python
from xgboost import XGBClassifier
model = XGBClassifier()
model.load_model(MODEL_PATH)
```

But the reloader later uses:

```python
new_model = joblib.load(MODEL_PATH)
```

That is wrong for `model_nfstream_features.json`.

It should reload the same way:

```python
from xgboost import XGBClassifier
new_model = XGBClassifier()
new_model.load_model(MODEL_PATH)
```

### 14.2 Old CICFlow Log Endpoint Bug

`/last_cicflow_log` references:

```python
LAST_CICFLOW_STDOUT
LAST_CICFLOW_STDERR
```

But the current pipeline uses NFStream:

```python
LAST_NFSTREAM_LOG
```

So the endpoint should be changed or ignored.

### 14.3 Gunicorn Note

Gunicorn can be used on Linux/WSL/server, but not as the normal native Windows setup.

This is a Flask/WSGI project, so Gunicorn is acceptable for deployment. For Windows, use the normal Flask commands above or Waitress.

Do not run multiple Gunicorn workers for `ai_whole_pipeline.py`, because multiple workers may start multiple watcher/retraining threads.

Use only one worker:

```bash
gunicorn -w 1 -b 127.0.0.1:5001 wsgi_ai:application
```

## 15. Troubleshooting Checklist

### Backend does not start

Check:

```powershell
python --version
python -c "import flask, pandas, xgboost, nfstream; print('ok')"
dir model_nfstream_features.json
rg "D:\\cp|D:\\wireshark" .
```

### Tshark capture does not start

Check:

```powershell
where tshark
tshark -D
```

Then update `iface` and Tshark path in `tshark_service.py`.

### No `.pcap` files appear

Check:

```powershell
Invoke-WebRequest http://127.0.0.1:5000/status
Invoke-WebRequest -Method POST http://127.0.0.1:5000/start_capture
dir flow_captures
```

Also try running PowerShell as Administrator because packet capture often needs elevated permissions.

### AI backend does not process captures

Check:

```powershell
dir flow_captures
dir cicflow_output
dir logs
Invoke-WebRequest http://127.0.0.1:5001/status
```

Make sure `ai_whole_pipeline.py` and `tshark_service.py` point to the same `flow_captures` folder.

### Chrome extension cannot connect

Make sure both servers are running:

```text
http://127.0.0.1:5000/status
http://127.0.0.1:5001/status
```

Then reload the extension at:

```text
chrome://extensions/
```

### Unsafe URLs never appear

This can be normal if captured traffic is classified as safe.

You can test manual blocking:

```powershell
Invoke-WebRequest -Method POST http://127.0.0.1:5001/block_manual -ContentType "application/json" -Body '{"domain":"example.com"}'
Invoke-WebRequest http://127.0.0.1:5001/unsafe_urls
```

Then reload/poll the extension and try opening:

```text
http://example.com
```

