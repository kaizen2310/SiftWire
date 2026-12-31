# SafeBrowse (Tshark SafeBrowse Shield)

**Real-time network flow intrusion detection and browser-level blocking powered by Tshark, NFStream, XGBoost, and a Manifest V3 Chrome Extension.**

SafeBrowse combines packet-level network flow analysis with browser-level request attribution so that malicious traffic patterns detected in raw network flows can be mapped back to the originating **parent domain** and blocked automatically inside Google Chrome. The system bridges both layers over local REST APIs (`127.0.0.1:5000` and `127.0.0.1:5001`) and includes a configurable continuous pseudo-label retraining loop and an optional remote forwarding bridge.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Key Features](#2-key-features)
3. [Application Preview & Assets](#3-application-preview--assets)
4. [Technical Architecture](#4-technical-architecture)
5. [How It Works Under the Hood](#5-how-it-works-under-the-hood)
6. [API Reference](#6-api-reference)
7. [Technology Stack](#7-technology-stack)
8. [Repository Structure](#8-repository-structure)
9. [Setup and Installation](#9-setup-and-installation)
10. [Usage Guide & End-to-End Walkthrough](#10-usage-guide--end-to-end-walkthrough)
11. [Testing and Verification](#11-testing-and-verification)
12. [Configuration Reference](#12-configuration-reference)
13. [Limitations and Future Improvements](#13-limitations-and-future-improvements)
14. [Additional Documentation](#14-additional-documentation)

---

## 1. Project Overview

Traditional browser protection relies primarily on static threat feeds, which cannot detect novel or behavioral network threats until a domain is listed. Conversely, traditional network intrusion detection systems (IDS) inspect packets and IP addresses without browser context—making it difficult to tell *which* website initiated a suspicious connection or to enforce clean domain-level blocking.

SafeBrowse connects three decoupled runtime processes:

1. **Chrome Extension (`final_tskark_extension/`)** — Enforces static threat-feed, URL-shortener, and ad/tracker blocking via `declarativeNetRequest`; observes `main_frame` and `xmlhttprequest` responses to map `parent` domains to server IPs; controls packet capture; and polls the ML backend to dynamically block flagged domains and IPs.
2. **Tshark Capture Service (`tshark_service.py`)** — A lightweight Flask control server (`127.0.0.1:5000`) that starts/stops `tshark` in a loop writing rolling 60-second `.pcap` files into `flow_captures/`.
3. **AI/ML Pipeline & API Server (`ai_whole_pipeline.py`)** — A multi-threaded Flask service (`127.0.0.1:5001`) that watches for completed `.pcap` files, extracts **31 statistical flow features** via **NFStream**, classifies flows with an **XGBoost** `XGBClassifier`, resolves destination IPs to parent domains, persists decisions to CSV, stages pseudo-labeled data for retraining, and hot-reloads updated model files without restarting the server.

An optional fourth script, **`bridge_sender.py`**, polls the local API every 2 seconds and forwards parent-domain verdicts to a configurable remote ingestion endpoint.

---

## 2. Key Features

| Feature | Implementation Details |
| :--- | :--- |
| **Hybrid Static + ML Browser Blocking** | `final_tskark_extension/background.js` loads up to 1,800 deduplicated URLs from 5 public phishing/malware feeds (rules `1–1800`), 5 redirect/shortener rules (`2001–2026`), and 5 ad/tracker rules (`3001–3013`). ML-detected domains and IPs sync dynamically using rule IDs `>= 10000` (capped at 15,000 rules). |
| **Temporary Domain Bypass** | `blocked.js` sends `{ type: "bypass", url }` to `background.js`, which stores the host in `bypassedHosts` (`chrome.storage.local`) and excludes it from `applyTsharkBlockingRules()`. |
| **Parent-Domain Context Attribution** | `chrome.webRequest.onResponseStarted` captures `main_frame` and `xmlhttprequest` destination IPs and POSTs `{ parent, source, timestamp }` to `/parent`. `ai_whole_pipeline.py` also resolves hostnames via `socket.gethostbyname_ex` and persists mappings as `parent/<domain>.json`. |
| **Automated Rolling Packet Capture** | `tshark_service.py` auto-detects `tshark` (`config.TSHARK_EXE`) and records rolling `.pcap` files (default `60s`) controlled via `/start_capture`, `/stop_capture`, and `/status`. |
| **NFStream 31-Feature Extraction** | `run_nfstream()` uses `nfstream.NFStreamer(source=pcap_file, statistical_analysis=True)` to extract 31 bidirectional/directional flow features mapped to CICFlowMeter-compatible column names, with optional `SAFEBROWSE_SCALE_MS_TO_US` conversion. |
| **XGBoost Flow Classification & Training** | `ai_whole_pipeline.py` runs `model.predict(X)` on sanitized `float32` features (`1` → `Attack` in `alerts.csv`, `0` → `Benign` in `safe.csv`). `model_training/retrain_model.py` supports both CICIDS2017 training (`--data-dir`) and synthetic smoke-test bootstrapping (`--bootstrap`). |
| **Hot-Reloading Model Thread** | `ModelReloader` daemon thread checks `os.path.getmtime(MODEL_PATH)` every `SAFEBROWSE_RELOAD_INTERVAL` seconds (default `60s`) and swaps the in-memory model without restarting Flask. |
| **Autonomous Retraining Scheduler** | `Scheduler` daemon thread checks `training_data/staging/*.csv` every `SAFEBROWSE_RETRAIN_INTERVAL` seconds (default `120s`), merges staged CSVs into a timestamped batch folder, and invokes `model_training/retrain_model.py`. |
| **Portable Environment Configuration** | `config.py` includes a stdlib `.env` loader with relative defaults rooted at the repository directory—no hardcoded machine-specific paths required. |
| **Optional Token Auth & CORS Control** | Set `SAFEBROWSE_API_TOKEN` to require `X-API-Token` on `POST /clear` and `POST /block_manual`, and configure `SAFEBROWSE_ALLOWED_ORIGINS` for CORS. |

---

## 3. Application Preview & Assets

This repository does not currently contain UI screenshots or demo recordings. The only checked-in visual asset is the extension icon:

| Asset | Path | Description |
| :--- | :--- | :--- |
| Extension Icon | `final_tskark_extension/icon.png` | 128×128 toolbar and manifest icon for **Tshark SafeBrowse Shield**. |

**Recommended screenshots to capture:**
1. Extension popup (`popup.html`) showing **Protection Active** toggle and capture **Idle** vs. **Capturing & Analyzing...** states.
2. Blocked warning page (`blocked.html`) triggered by a manual block test.
3. Terminal output of `tshark_service.py` (`:5000`), `ai_whole_pipeline.py` (`:5001`), and `bridge_sender.py`.
4. Chrome `chrome://extensions/` panel showing **Tshark SafeBrowse Shield** loaded in Developer Mode.

---

## 4. Technical Architecture

### 4.1 System Architecture

```mermaid
flowchart TB
    subgraph Browser["Google Chrome (Manifest V3)"]
        EXT_BG["background.js\n(Service Worker)"]
        EXT_UI["popup.html / popup.js\n(Control UI)"]
        EXT_BLK["blocked.html / blocked.js\n(Warning & Bypass Page)"]
        DNR["declarativeNetRequest\nRules 1-3013 (Feeds/Ads)\nRules 10000+ (ML Blocklist)"]
        WEBREQ["webRequest.onResponseStarted\n(main_frame / xmlhttprequest)"]
    end

    subgraph CaptureSvc["tshark_service.py (:5000)"]
        TS_API["Flask Control API\n/start_capture /stop_capture /status"]
        TS_PROC["tshark\n(rolling .pcap)"]
    end

    subgraph Pipeline["ai_whole_pipeline.py (:5001)"]
        FL_API["Flask REST API\n(Daemon Thread)"]
        WATCH["watcher_loop()\n(Main Thread, 6s poll)"]
        NFS["NFStreamer\n(31 flow features)"]
        XGB["XGBClassifier\n(In-Memory Model)"]
        RELOAD["ModelReloader\n(Daemon Thread, 60s poll)"]
        SCHED["Scheduler\n(Daemon Thread, 120s poll)"]
    end

    subgraph Storage["Local Filesystem (via config.py)"]
        PCAPS["flow_captures/*.pcap\n& processed/"]
        PARENTS["parent/*.json\n(Domain -> IP list)"]
        CSVS["alerts.csv & safe.csv"]
        STAGING["training_data/staging/\n& timestamped batches"]
        MODEL_FILE["models/active/\nmodel_nfstream_features.json"]
        RETRAIN["model_training/retrain_model.py"]
    end

    subgraph Optional["Optional Bridge"]
        BRIDGE["bridge_sender.py\n(2s poll)"]
        CLOUD["Configured Remote\n/api/ingest/unsafe-url"]
    end

    EXT_UI -- "chrome.runtime.sendMessage" --> EXT_BG
    EXT_BG -- "POST /start_capture, /stop_capture" --> TS_API
    TS_API --> TS_PROC
    TS_PROC -- "writes .pcap" --> PCAPS

    WEBREQ -- "POST /parent" --> FL_API
    FL_API -- "read/write" --> PARENTS
    EXT_BG -- "GET /unsafe_urls, /safe_urls,\n/unsafe_ips, /safe_ips" --> FL_API
    EXT_BG --> DNR
    DNR -- "redirect main_frame/sub_frame" --> EXT_BLK

    WATCH -- "is_file_ready() & read" --> PCAPS
    WATCH --> NFS
    NFS -- "merged_output.csv" --> XGB
    XGB -- "correlate IP -> domain" --> PARENTS
    XGB -- "append Attack/Benign" --> CSVS
    XGB -- "save .labeled.csv" --> STAGING

    RELOAD -- "watch mtime" --> MODEL_FILE
    RELOAD -. "hot-swap" .-> XGB
    SCHED -- "merge CSVs & subprocess.run" --> RETRAIN
    RETRAIN -. "writes updated model" .-> MODEL_FILE

    BRIDGE -- "GET /alerts, /safe_urls" --> FL_API
    BRIDGE -- "POST JSON payload" --> CLOUD
```

### 4.2 End-to-End Sequence

```mermaid
sequenceDiagram
    actor User
    participant Popup as Extension Popup
    participant BG as background.js
    participant TS as tshark_service.py (:5000)
    participant FS as flow_captures/
    participant AI as ai_whole_pipeline.py (:5001)
    participant DNR as Chrome DNR

    User->>Popup: Click "Start Capture"
    Popup->>BG: sendMessage({ cmd: "start_capture" })
    BG->>TS: POST /start_capture
    TS->>TS: Spawn tshark (-a duration:60)
    TS-->>BG: 200 OK { message: "Started capturing" }
    BG->>BG: startPolling()

    User->>BG: Browse websites
    BG->>AI: POST /parent { parent, source: ip }
    AI->>AI: Resolve DNS & save parent/<domain>.json

    TS-->>FS: Finish writing capture_<ts>.pcap
    AI->>AI: Extract 31 NFStream features -> XGBClassifier.predict(X)
    AI->>AI: Correlate dst_ip -> parent domain via parent/*.json
    AI->>AI: Append to alerts.csv or safe.csv & move pcap to processed/

    BG->>AI: Poll /unsafe_urls, /safe_urls, /unsafe_ips, /safe_ips
    AI-->>BG: JSON lists
    BG->>DNR: updateDynamicRules(remove >=10000, add non-bypassed ||host^)
```

---

## 5. How It Works Under the Hood

### 5.1 NFStream 31-Feature Mapping

`run_nfstream()` in `ai_whole_pipeline.py` runs `NFStreamer(source=pcap_file, statistical_analysis=True)` and maps columns to the 31 features expected by `XGBClassifier` (`NFSTREAM_FEATURE_COLUMNS`):

| Category | Model Feature Name | NFStream Source Expression |
| :--- | :--- | :--- |
| Duration | `Flow Duration` | `bidirectional_duration_ms * time_scale` |
| Packet Counts | `Total Fwd Packets` / `Total Backward Packets` | `src2dst_packets` / `dst2src_packets` |
| Byte Counts | `Total Length of Fwd Packets` / `Total Length of Bwd Packets` | `src2dst_bytes` / `dst2src_bytes` |
| Fwd Packet Size | `Fwd Packet Length Mean` / `Max` / `Min` | `src2dst_mean_ps` / `src2dst_max_ps` / `src2dst_min_ps` |
| Bwd Packet Size | `Bwd Packet Length Mean` / `Max` / `Min` | `dst2src_mean_ps` / `dst2src_max_ps` / `dst2src_min_ps` |
| Flow Rates | `Flow Bytes/s` / `Flow Packets/s` | Totals divided by `max(duration_ms / 1000, 0.001)` |
| Flow IAT | `Flow IAT Mean` / `Max` / `Min` | `bidirectional_{mean,max,min}_piat_ms * time_scale` |
| Directional IAT | `Fwd IAT Mean` / `Bwd IAT Mean` | `{src2dst,dst2src}_mean_piat_ms * time_scale` |
| TCP Flags | `FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG Flag Count` | `bidirectional_{flag}_packets` |
| Averages | `Average Packet Size` | `total_bytes / max(total_packets, 1)` |
| Bulk Approximations | `Fwd Avg Bytes/Bulk` / `Bwd Avg Bytes/Bulk` | `src2dst_bytes / max(src2dst_packets, 1)` (and `dst2src`) |
| Subflow Proxies | `Subflow Fwd/Bwd Packets` & `Bytes` | Same as `src2dst_*` / `dst2src_*` totals |

`time_scale` is `1.0` by default or `1000.0` when `SAFEBROWSE_SCALE_MS_TO_US=true` (for models trained on CICIDS2017 microsecond units).

### 5.2 Training & Retraining (`model_training/retrain_model.py`)

- **Real training:** `uv run python model_training/retrain_model.py --data-dir ./CICIDS2017` loads historical labeled CSVs and any staged pseudo-labeled CSVs in `training_data/staging/` or `training_data/*/merged_training.csv`, balances up to `--max-per-class` rows (default `200000`), trains a binary `XGBClassifier` (`n_estimators=200`, `max_depth=8`, `learning_rate=0.1`, `subsample=0.8`), writes versioned weights + `.metrics.json` to `models/versions/`, and promotes them to `models/active/`.
- **Synthetic bootstrap (smoke test only):** `uv run python model_training/retrain_model.py --bootstrap` generates a 1,000-row synthetic dataset (500 benign / 500 attack) and saves a valid model flagged with `"synthetic_bootstrap": true` in its metrics JSON. Never use a bootstrap model for real threat detection.

### 5.3 Checked-In Evaluation Artifacts

| Artifact | Scope / Dataset | Features | Accuracy | Notes |
| :--- | :--- | :---: | :---: | :--- |
| `comparison_results.json` (`model_a`) | CICIDS2017 (all 8 CSVs, multi-class) | 78 | `99.90%` | `132.3s` train time |
| `comparison_results.json` (`model_b`) | CICIDS2017 (same split) | 31 | `98.58%` | `84.2s` train time (`-1.32%` diff) |
| `models/versions/model_nfstream_features_20260827_124342.metrics.json` | CICIDS2017 (Fri PortScan, Thu Infiltration, Fri DDoS) | 31 | `99.45%` | Weights placeholder is 0 bytes until retrained |
| `models/active/model_nfstream_features.metrics.json` (`20260827_124733`) | CICIDS2017 (Mon, Tue, Wed) | 31 | `96.53%` | Active weights file must be generated via `retrain_model.py` |

### 5.4 Chrome Extension Rule ID Partitioning

| Rule ID Range | Source | Action |
| :--- | :--- | :--- |
| `1 – 1800` | 5 public phishing/malware feeds | Redirect → `/blocked.html` (`main_frame`) |
| `2001 – 2026` | 5 hardcoded URL-shortener / redirect rules | Redirect → `/blocked.html` (`main_frame`) |
| `3001 – 3013` | 5 hardcoded ad/tracker rules | Block |
| `10000 – 24999` | Live ML backend (`unsafe_urls` + `unsafe_ips`, minus `bypassedHosts`) | Redirect → `/blocked.html` (`main_frame`, `sub_frame`) |

---

## 6. API Reference

### 6.1 AI Pipeline API (`ai_whole_pipeline.py` — `http://127.0.0.1:5001`)

| Method | Endpoint | Purpose | Auth (when `SAFEBROWSE_API_TOKEN` is set) |
| :---: | :--- | :--- | :---: |
| `GET` | `/alerts` | Return `{ "blocked_parents": [...], "blocked_ips": [...] }` | None |
| `GET` | `/safe_flows` | Return `{ "safe_parents": [...], "safe_ips": [...] }` (excluding blocked) | None |
| `GET` | `/safe_urls` | Alias returning `{ "safe_urls": [...] }` | None |
| `GET` | `/unsafe_urls` | Alias returning `{ "unsafe_urls": [...] }` | None |
| `GET` | `/unsafe_ips` | Return `{ "unsafe_ips": [...] }` | None |
| `GET` | `/safe_ips` | Return `{ "safe_ips": [...] }` (excluding blocked) | None |
| `GET` | `/parent_mappings` | Dump all `parent/*.json` mappings | None |
| `POST` | `/parent` | Register `{ "parent": "example.com", "source": "1.2.3.4" }` or `"sources": [...]` | None |
| `POST` | `/block_manual` | Manually block `{ "ip": "..." }` and/or `{ "domain": "..." }` | `X-API-Token` |
| `GET` | `/status` | Return folder paths, counts, and `model_last_updated` | None |
| `POST` | `/clear` | Clear in-memory sets and delete `alerts.csv` & `safe.csv` | `X-API-Token` |
| `GET` | `/last_nfstream_log` (alias `/last_cicflow_log`) | Return `{ "stdout": "<last_nfstream.log>", "stderr": "" }` | None |

### 6.2 Tshark Capture API (`tshark_service.py` — `http://127.0.0.1:5000`)

| Method | Endpoint | Purpose | Response Shape |
| :---: | :--- | :--- | :--- |
| `POST` | `/start_capture` | Start looping rolling `tshark` captures | `{ "message": "Started capturing" }` |
| `POST` | `/stop_capture` | Stop loop and terminate `tshark` | `{ "message": "Stopped capturing" }` |
| `GET` | `/status` | Return capture state, interface, output dir, executable, duration | `{ "running": bool, "iface": "...", "folder": "...", "tshark": "...", "duration_seconds": N }` |

---

## 7. Technology Stack

| Layer | Technology | Role |
| :--- | :--- | :--- |
| **Browser Extension** | Chrome Manifest V3, Vanilla JS, HTML/CSS | Static/dynamic DNR blocking, parent-domain attribution, capture UI |
| **Backend & APIs** | Python 3.10/3.11+, Flask, `flask-cors` | REST APIs (`:5000`, `:5001`), multi-threaded orchestration |
| **Packet Capture & Flow Extraction** | Wireshark / `tshark`, NFStream | Rolling `.pcap` capture and 31-feature flow extraction |
| **ML & Data Processing** | XGBoost, pandas, NumPy, joblib, scikit-learn | Inference, evaluation, and training/retraining |
| **Configuration** | `config.py` + `.env.example` | Portable stdlib `.env` loading |
| **Testing** | Python `unittest` (`tests/test_core.py`) | Offline checks for config, syntax, manifest, normalization, and CLI parser |

---

## 8. Repository Structure

```text
SafeBrowse/
├── config.py                       # Portable env-based configuration loader (reads .env if present)
├── .env.example                    # Environment variable template
├── pyproject.toml                  # uv project configuration & dependencies
├── .python-version                 # Pins Python 3.11 for uv
├── requirements.txt                # Pip-compatible dependency list
├── ai_whole_pipeline.py            # Main Flask API (:5001), PCAP watcher, NFStream mapper, XGBoost inference
├── tshark_service.py               # Flask capture control API (:5000) wrapping tshark
├── bridge_sender.py                # Optional 2s poller forwarding parent verdicts to a remote API
├── list_model_versions.py          # CLI reader for models/active and models/versions metadata
├── retrain_model.py                # Top-level wrapper invoking model_training/retrain_model.py
├── model_training/
│   └── retrain_model.py            # XGBoost training/retraining script (--data-dir / --bootstrap)
├── tests/
│   └── test_core.py                # Standard-library unittest suite
├── final_tskark_extension/         # Chrome Manifest V3 extension ("Tshark SafeBrowse Shield" v1.0.0)
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html / popup.js
│   ├── blocked.html / blocked.js
│   ├── rules.json
│   └── icon.png
├── models/
│   ├── active/
│   │   └── model_nfstream_features.metrics.json
│   └── versions/
│       ├── model_nfstream_features_20260827_124342.metrics.json
│       └── model_nfstream_features_20260827_124733.metrics.json
├── parent/                         # Per-domain JSON mappings (domain -> IP list)
├── alerts.csv                      # Persisted Attack / ManualBlock rows
├── safe.csv                        # Persisted Benign flow rows
├── comparison_results.json         # CICIDS2017 benchmark: 78-feature vs 31-feature XGBoost
├── docs/                           # Setup guide, run notes, legacy README
└── archive/                        # Legacy notebooks, debug logs, and experiment scripts
```

---

## 9. Setup and Installation

### Prerequisites

- **Python 3.10 or 3.11** recommended
- **Wireshark with Tshark** (on Windows, install with Npcap; on Linux/macOS, ensure `tshark` is on `PATH`)
- **Google Chrome** for the unpacked extension

### 9.1 Install Dependencies with `uv` & Configure `.env`

```powershell
uv sync                  # Installs Python 3.11 & dependencies, generates uv.lock
copy .env.example .env   # On Linux/macOS: cp .env.example .env
```

*(Using `uv add <pkg>` works directly because `pyproject.toml` is configured.)*

Edit `.env` if you need to change `TSHARK_IFACE` (check interfaces with `tshark -D`), `SAFEBROWSE_SCALE_MS_TO_US`, or `SAFEBROWSE_API_TOKEN`.

### 9.2 Create or Train the Active XGBoost Model

Choose one option:

```powershell
# Option A (Recommended): Train on real CICIDS2017 CSV files
uv run python model_training/retrain_model.py --data-dir ./CICIDS2017

# Option B (Smoke testing only): Create a synthetic bootstrap model
uv run python model_training/retrain_model.py --bootstrap
```

### 9.3 Start the Services

```powershell
# Terminal 1: Tshark capture service (http://127.0.0.1:5000)
uv run python tshark_service.py

# Terminal 2: AI pipeline & API (http://127.0.0.1:5001)
uv run python ai_whole_pipeline.py
```

*(Optional)* Terminal 3 for remote forwarding:

```powershell
uv run python bridge_sender.py
```

### 9.4 Load the Chrome Extension

1. Open `chrome://extensions/` in Google Chrome.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `final_tskark_extension/`.

---

## 10. Usage Guide & End-to-End Walkthrough

1. Verify both services respond:
   ```powershell
   curl http://127.0.0.1:5000/status
   curl http://127.0.0.1:5001/status
   ```
2. Open the extension popup, confirm **Protection Active** is enabled, and click **Start Capture**.
3. Browse normally so `background.js` registers parent-domain mappings via `POST /parent`.
4. After the first capture window rotates, `watcher_loop()` extracts 31 NFStream features, runs XGBoost inference, writes rows to `alerts.csv` / `safe.csv`, and moves the `.pcap` to `flow_captures/processed/`.
5. Verify blocking immediately via manual block:
   ```powershell
   curl -X POST http://127.0.0.1:5001/block_manual -H "Content-Type: application/json" -d "{\"domain\":\"example.com\"}"
   ```
6. Click **Stop Capture** when finished.

---

## 11. Testing and Verification

Run the offline unit test suite (requires only Python standard library):

```powershell
uv run python -m unittest discover -s tests -v
```

Latest verified run in this workspace: **8 tests ran in 0.293s — OK** (covering `config.py` defaults, `.env` parsing, `py_compile` checks across all 7 Python modules, `manifest.json` validity, removal of excluded docs, feature count consistency, domain normalization logic, and `retrain_model.py` CLI parsing).

Verify model metadata with:

```powershell
uv run python list_model_versions.py
```

---

## 12. Configuration Reference

All settings live in `config.py` and can be overridden in `.env` or environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SAFEBROWSE_BASE_DIR` | `<repo root>` | Root directory for captures, CSVs, logs, `parent/`, and `models/` |
| `SAFEBROWSE_MODEL_PATH` | `models/active/model_nfstream_features.json` | Active XGBoost JSON model file |
| `SAFEBROWSE_MODEL_TRAINING_DIR` | `model_training/` | Directory containing `retrain_model.py` |
| `SAFEBROWSE_API_HOST` / `SAFEBROWSE_API_PORT` | `127.0.0.1` / `5001` | Flask AI pipeline bind address |
| `SAFEBROWSE_ALLOWED_ORIGINS` | `*` | Comma-separated CORS origins |
| `SAFEBROWSE_API_TOKEN` | *(empty)* | Optional token required via `X-API-Token` on `/clear` and `/block_manual` |
| `SAFEBROWSE_POLL_INTERVAL` | `6` | Seconds between `flow_captures/*.pcap` scans |
| `SAFEBROWSE_NFSTREAM_TIMEOUT` | `180` | Declared timeout constant (not enforced inside `NFStreamer`) |
| `SAFEBROWSE_RELOAD_INTERVAL` | `60` | Seconds between model `mtime` checks |
| `SAFEBROWSE_RETRAIN_INTERVAL` | `120` | Seconds between `training_data/staging/` checks |
| `SAFEBROWSE_KEEP_ISOLATED_DIR` | `false` | Retain temporary per-pcap folders for debugging |
| `SAFEBROWSE_SAVE_NFSTREAM_LOGS` | `true` | Write processing summaries to `logs/last_nfstream.log` |
| `SAFEBROWSE_SCALE_MS_TO_US` | `false` | Multiply NFStream ms duration/IAT fields by `1000` for CICIDS2017-trained models |
| `TSHARK_HOST` / `TSHARK_PORT` | `127.0.0.1` / `5000` | Tshark capture service bind address |
| `TSHARK_PATH` | Auto-detected | Explicit path to `tshark` executable |
| `TSHARK_IFACE` | `Wi-Fi` | Capture interface passed to `tshark -i` |
| `TSHARK_CAPTURE_DURATION` | `60` | Seconds per rolling `.pcap` file |
| `BRIDGE_LOCAL_API_BASE` | `http://127.0.0.1:5001` | Source API for `bridge_sender.py` |
| `BRIDGE_WEBSITE_BASE_URL` | `https://webguard-ofao.onrender.com` | Destination API for `bridge_sender.py` |
| `BRIDGE_CHECK_INTERVAL` | `2` | Polling interval in seconds for `bridge_sender.py` |
| `BRIDGE_SOURCE_LABEL` | `safebrowse_bridge` | `source` field sent in bridge JSON payloads |

---

## 13. Limitations and Future Improvements

- **Live runtime dependencies not pre-installed in this sandbox:** `flask`, `flask-cors`, `xgboost`, `nfstream`, `scikit-learn`, and `tshark` must be installed on your host machine to run packet captures and real model training/inference.
- **No trained model weights bundled:** Run `uv run python model_training/retrain_model.py --data-dir ./CICIDS2017` (or `--bootstrap` for smoke testing) before starting `ai_whole_pipeline.py`.
- **Remote safe-URL endpoint workaround:** `bridge_sender.py` posts low-risk URLs to `/api/ingest/unsafe-url` because `/api/ingest/safe-url` returned HTTP `500` during earlier testing.
- **In-memory bridge deduplication:** Restarting `bridge_sender.py` resets `sent_unsafe` and `sent_safe`.
- **MV3 alarm clamping:** Chrome may clamp `chrome.alarms.create(..., { periodInMinutes: 8/60 })` to 30s–60s depending on browser version.

---

## 14. Additional Documentation

- [`docs/END_TO_END_SETUP.md`](docs/END_TO_END_SETUP.md) — Step-by-step setup guide.
- [`docs/PROJECT_RUN_NOTES.md`](docs/PROJECT_RUN_NOTES.md) — Historical development and run notes.
- [`docs/README.md`](docs/README.md) — Original shorter README.
