# SiftWire

**Real-time flow sifting and domain-level browser blocking powered by Tshark, NFStream, XGBoost, a Manifest V3 Chrome Extension, and a self-hosted cloud dashboard.**

SiftWire splits intrusion detection cleanly between the **edge (your local machine)** and the **cloud (a lightweight PostgreSQL-backed dashboard)**. Packet capture, statistical flow extraction, XGBoost inference, and Chrome `declarativeNetRequest` blocking run locally for privacy and zero cloud ML cost—while detected domain verdicts stream over an authenticated REST bridge into a crisp light SaaS monitoring dashboard.

## Table of Contents

 1. [Project Overview](#1-project-overview)

 2. [Key Features](#2-key-features)

 3. [Technical Architecture](#3-technical-architecture)

 4. [How It Works Under the Hood](#4-how-it-works-under-the-hood)

 5. [API Reference](#5-api-reference)

 6. [Technology Stack](#6-technology-stack)

 7. [Repository Structure](#7-repository-structure)

 8. [Local Setup with `uv`](#8-local-setup-with-uv)

 9. [Running Locally & End-to-End Smoke Test](#9-running-locally--end-to-end-smoke-test)

10. [Deploying the Cloud Dashboard](#10-deploying-the-cloud-dashboard)

11. [Testing & Verified Results](#11-testing--verified-results)

12. [Configuration Reference](#12-configuration-reference)

13. [Limitations & Troubleshooting](#13-limitations--troubleshooting)

## 1. Project Overview

### Problem

Static browser blocklists cannot detect novel or behavioral network threats until a domain is publicly listed. Traditional network intrusion detection systems (IDS) inspect raw packets and IP addresses without browser context—making it hard to know *which* website initiated a flow or to block malicious domains cleanly at the tab level.

### Solution

SiftWire connects four modular components:

1. **Chrome Extension (`final_tskark_extension/`)** — Enforces static phishing/malware feeds, URL-shortener rules, and ad/tracker rules; observes `main_frame` and `xmlhttprequest` responses to map **parent domains** to server IPs; controls packet capture; syncs ML-flagged blocklists dynamically; and provides a light SaaS warning/bypass page.

2. **Tshark Capture Service (`tshark_service.py`)** — Local Flask API (`127.0.0.1:5000`) wrapping `tshark` to write rolling 60-second `.pcap` files into `flow_captures/`.

3. **AI Pipeline & API Server (`ai_whole_pipeline.py`)** — Multi-threaded Flask service (`127.0.0.1:5001`) that watches completed `.pcap` files, extracts **31 flow features** via **NFStream**, classifies flows with **XGBoost**, attributes IPs to parent domains, persists verdicts to CSV, stages pseudo-labeled data for autonomous retraining, and hot-reloads updated model files.

4. **Cloud Dashboard & Ingestion API (`dashboard/`)** — Self-hosted Flask + PostgreSQL (with automatic local SQLite fallback) web dashboard featuring `X-API-Key` protection, live search/status filtering, verdict distribution bar, manual entry modal, CSV export, and 10-second auto-refresh. Connected via **`bridge_sender.py`**.

## 2. Key Features

| Feature | Implementation Details | 
| ----- | ----- | 
| **Hybrid Static + ML Blocking** | `background.js` syncs up to 1,800 deduplicated URLs from 5 public feeds (rules `1–1800`), 5 shortener/redirect rules (`2001–2026`), and 5 ad/tracker rules (`3001–3013`). ML-flagged domains/IPs use dynamic rule IDs `>= 10000` (capped at 15,000). | 
| **Parent-Domain Attribution** | `chrome.webRequest.onResponseStarted` POSTs `{ parent, source: ip, timestamp }` to `/parent`. The backend expands DNS aliases via `socket.gethostbyname_ex` and persists `parent/<domain>.json`. | 
| **Working Temporary Bypass** | `blocked.js` sends `{ type: "bypass", url }` to `background.js`, which stores bypassed hosts in `bypassedHosts` (`chrome.storage.local`) and excludes them from `applyTsharkBlockingRules()`. | 
| **Windows-Safe NFStream Pipeline** | `ai_whole_pipeline.py` loads XGBoost lazily inside `if __name__ == "__main__":` (`load_initial_model()`), preventing Windows `multiprocessing` workers spawned by `NFStreamer` from reloading the model 7× per `.pcap`. | 
| **Duplicate-Safe CICIDS2017 Training** | `model_training/retrain_model.py` strips whitespace, deduplicates colliding columns (e.g., `Fwd Header Length`), keeps only the 31 model features + `Label`, balances classes up to `--max-per-class`, and supports both `--data-dir` and `--bootstrap`. | 
| **Autonomous Retraining & Hot Reload** | `Scheduler` daemon thread checks `training_data/staging/` every `120s`, merges staged pseudo-labeled CSVs, and runs `model_training/retrain_model.py`. `ModelReloader` watches model `mtime` every `60s` and swaps the in-memory model cleanly. | 
| **Authenticated Cloud Dashboard** | `dashboard/app.py` supports PostgreSQL via `psycopg` when `DATABASE_URL` is set (Neon / Supabase) and falls back to SQLite (`siftwire.db`). Write/delete routes enforce `X-API-Key` when `DASHBOARD_API_KEY` is configured. | 
| **One-Command Local Launcher** | `start_siftwire.ps1` launches `tshark_service.py`, `ai_whole_pipeline.py`, and `bridge_sender.py` in separate titled PowerShell windows via `uv run python` (supports `-NoBridge`). | 
| **Portable `uv` + `.env` Config** | `pyproject.toml` + `.python-version` (`3.11`) configure `uv` with `package = false`. `config.py` includes a stdlib `.env` loader with repo-relative defaults and auto-detects `tshark` on `PATH`. | 

## 3. Technical Architecture

### 3.1 Hybrid Edge + Cloud System Architecture

```
flowchart TB
    subgraph Edge["Local Machine (Edge — Free, Private, Low Latency)"]
        subgraph Browser["Google Chrome (Manifest V3 — SiftWire)"]
            EXT_UI["popup.html / popup.js\n(Light SaaS Control UI)"]
            EXT_BG["background.js\n(Service Worker)"]
            EXT_BLK["blocked.html / blocked.js\n(Warning & Bypass)"]
            DNR["declarativeNetRequest\nRules 1-3013 | 10000+"]
            WEBREQ["webRequest.onResponseStarted"]
        end

        subgraph Capture["tshark_service.py (:5000)"]
            TS_API["Flask Control API\n/start_capture /stop_capture /status"]
            TS_BIN["tshark (60s rolling .pcap)"]
        end

        subgraph Engine["ai_whole_pipeline.py (:5001)"]
            FL_API["Flask REST API"]
            WATCH["watcher_loop() (6s poll)"]
            NFS["NFStreamer (31 features)"]
            XGB["XGBClassifier\n(loaded once in main process)"]
            RELOAD["ModelReloader (60s poll)"]
            SCHED["Scheduler (120s poll)"]
        end

        subgraph LocalStore["Local Filesystem"]
            PCAPS["flow_captures/*.pcap\n& processed/"]
            PARENTS["parent/*.json"]
            CSVS["alerts.csv & safe.csv"]
            MODELS["models/active/ & versions/"]
            RETRAIN["model_training/retrain_model.py"]
        end

        BRIDGE["bridge_sender.py\n(2s poll, X-API-Key, 30s timeout)"]
    end

    subgraph Cloud["Cloud (Self-Hosted Free Tier)"]
        DASH["SiftWire Dashboard\ndashboard/app.py (Flask + Gunicorn)"]
        UI["templates/index.html\n(Crisp Light SaaS UI)"]
        DB[("PostgreSQL (Neon / Supabase)\nor local SQLite fallback")]
    end

    EXT_UI --> EXT_BG
    EXT_BG -- "POST /start_capture, /stop_capture" --> TS_API
    TS_API --> TS_BIN
    TS_BIN -- "writes .pcap" --> PCAPS
    WEBREQ -- "POST /parent" --> FL_API
    FL_API --> PARENTS
    EXT_BG -- "GET /unsafe_urls, /safe_urls,\n/unsafe_ips, /safe_ips" --> FL_API
    EXT_BG --> DNR
    DNR --> EXT_BLK

    WATCH --> PCAPS
    WATCH --> NFS
    NFS --> XGB
    XGB --> PARENTS
    XGB --> CSVS
    RELOAD -- "watch mtime" --> MODELS
    RELOAD -. "hot-swap" .-> XGB
    SCHED -- "subprocess.run" --> RETRAIN
    RETRAIN -. "promote model" .-> MODELS

    BRIDGE -- "GET /alerts, /safe_urls" --> FL_API
    BRIDGE -- "POST /api/ingest/unsafe-url\nPOST /api/ingest/safe-url" --> DASH
    DASH --> DB
    DASH --> UI

```

### 3.2 End-to-End Request & Verdict Sequence

```
sequenceDiagram
    actor User
    participant Ext as SiftWire Extension
    participant TS as tshark_service.py (:5000)
    participant AI as ai_whole_pipeline.py (:5001)
    participant BR as bridge_sender.py
    participant Cloud as SiftWire Cloud Dashboard

    User->>Ext: Click "Start Capture"
    Ext->>TS: POST /start_capture
    TS->>TS: Spawn tshark (-a duration:60)
    TS-->>Ext: 200 OK

    User->>Ext: Browse websites
    Ext->>AI: POST /parent { parent, source: ip }
    AI->>AI: Save parent/<domain>.json

    TS-->>AI: Completed capture_<ts>.pcap
    AI->>AI: NFStreamer (31 features) -> XGBClassifier.predict(X)
    AI->>AI: Correlate dst_ip -> parent domain -> alerts.csv / safe.csv

    Ext->>AI: Poll /unsafe_urls, /unsafe_ips
    AI-->>Ext: JSON lists
    Ext->>Ext: Update DNR rules (excluding bypassedHosts)

    BR->>AI: Poll /alerts & /safe_urls (2s)
    BR->>Cloud: POST /api/ingest/unsafe-url or /safe-url (X-API-Key)
    Cloud-->>BR: 201 Created { status: "stored" }

```

### 3.3 Why Capture & ML Stay Local

* **`tshark_service.py` must stay local:** a cloud server cannot sniff raw packets from your laptop's Wi-Fi adapter (Npcap).

* **`ai_whole_pipeline.py` stays local for cost & privacy:** `pandas` + `xgboost` + `nfstream` + `scikit-learn` retraining exceeds free-tier `256–512 MB` RAM limits, and running locally keeps raw `.pcap` traffic metadata off third-party servers.

* **`dashboard/` runs in the cloud:** lightweight Flask + `gunicorn` + external free PostgreSQL stores only domain-level JSON verdicts with minimal RAM and durable history.

## 4. How It Works Under the Hood

### 4.1 NFStream 31-Feature Mapping

`run_nfstream()` runs `NFStreamer(source=pcap_file, statistical_analysis=True)` and maps columns to the exact 31 features used by `XGBClassifier` (`NFSTREAM_FEATURE_COLUMNS`):

| Category | Model Feature Name | NFStream Source Expression | 
| ----- | ----- | ----- | 
| Duration | `Flow Duration` | `bidirectional_duration_ms * time_scale` | 
| Packet Counts | `Total Fwd Packets` / `Total Backward Packets` | `src2dst_packets` / `dst2src_packets` | 
| Byte Counts | `Total Length of Fwd Packets` / `Total Length of Bwd Packets` | `src2dst_bytes` / `dst2src_bytes` | 
| Fwd Packet Size | `Fwd Packet Length Mean` / `Max` / `Min` | `src2dst_{mean,max,min}_ps` | 
| Bwd Packet Size | `Bwd Packet Length Mean` / `Max` / `Min` | `dst2src_{mean,max,min}_ps` | 
| Flow Rates | `Flow Bytes/s` / `Flow Packets/s` | Totals divided by `max(duration_ms / 1000, 0.001)` | 
| Flow IAT | `Flow IAT Mean` / `Max` / `Min` | `bidirectional_{mean,max,min}_piat_ms * time_scale` | 
| Directional IAT | `Fwd IAT Mean` / `Bwd IAT Mean` | `{src2dst,dst2src}_mean_piat_ms * time_scale` | 
| TCP Flags | `FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG Flag Count` | `bidirectional_{flag}_packets` | 
| Averages | `Average Packet Size` | `total_bytes / max(total_packets, 1)` | 
| Bulk Approximations | `Fwd Avg Bytes/Bulk` / `Bwd Avg Bytes/Bulk` | `src2dst_bytes / max(src2dst_packets, 1)` (and `dst2src`) | 
| Subflow Proxies | `Subflow Fwd/Bwd Packets` & `Bytes` | Same as `src2dst_*` / `dst2src_*` totals | 

`time_scale` is `1.0` by default, or `1000.0` when `SAFEBROWSE_SCALE_MS_TO_US=true` (for models trained on CICIDS2017 microsecond units).

### 4.2 Training & Retraining (`model_training/retrain_model.py`)

* **Real training:** `uv run python model_training/retrain_model.py --data-dir ./CICIDS2017` deduplicates columns, selects the 31 features + `Label`, balances up to `--max-per-class` rows (default `200000`), trains a binary `XGBClassifier` (`n_estimators=200`, `max_depth=8`, `learning_rate=0.1`, `subsample=0.8`), writes versioned weights + `.metrics.json` to `models/versions/`, and promotes them to `models/active/`.

* **Smoke-test bootstrap:** `--bootstrap` trains on a 1,000-row synthetic dataset (500/500) tagged `"synthetic_bootstrap": true`. Never run `--bootstrap` after real training unless you intend to overwrite the active model temporarily.

### 4.3 Dual-Database Cloud Dashboard (`dashboard/app.py`)

* When `DATABASE_URL` starts with `postgresql://` (or `postgres://`, automatically normalized), all queries run against PostgreSQL via `psycopg`.

* When `DATABASE_URL` is unset, it creates and uses local SQLite (`dashboard/siftwire.db`).

* Schema table `events`: `id`, `url`, `domain`, `risk_score`, `risk_level`, `category`, `source`, `detected_at`, `created_at` (indexed on `domain` and `risk_level`).

## 5. API Reference

### 5.1 Local Capture API (`tshark_service.py` — `http://127.0.0.1:5000`)

| Method | Endpoint | Purpose | 
| ----- | ----- | ----- | 
| `POST` | `/start_capture` | Start looping rolling `tshark` `.pcap` captures | 
| `POST` | `/stop_capture` | Stop loop and terminate active `tshark` process | 
| `GET` | `/status` | Return `{ running, iface, folder, tshark, duration_seconds }` | 

### 5.2 Local AI Pipeline API (`ai_whole_pipeline.py` — `http://127.0.0.1:5001`)

| Method | Endpoint | Purpose | Auth (if `SAFEBROWSE_API_TOKEN` set) | 
| ----- | ----- | ----- | ----- | 
| `GET` | `/alerts` | List `{ blocked_parents, blocked_ips }` | None | 
| `GET` | `/safe_flows` | List `{ safe_parents, safe_ips }` (excluding blocked) | None | 
| `GET` | `/unsafe_urls` / `/safe_urls` | Domain-only aliases | None | 
| `GET` | `/unsafe_ips` / `/safe_ips` | IP-only aliases | None | 
| `GET` | `/parent_mappings` | Dump all `parent/*.json` mappings | None | 
| `POST` | `/parent` | Register `{ parent, source }` or `{ parent, sources: [...] }` | None | 
| `POST` | `/block_manual` | Manually block `{ ip }` and/or `{ domain }` | `X-API-Token` | 
| `GET` | `/status` | Folder paths, counts, and `model_last_updated` | None | 
| `POST` | `/clear` | Clear in-memory sets and delete `alerts.csv` & `safe.csv` | `X-API-Token` | 
| `GET` | `/last_nfstream_log` (alias `/last_cicflow_log`) | Return `{ stdout: "<last_nfstream.log>", stderr: "" }` | None | 

### 5.3 Cloud Dashboard API (`dashboard/app.py`)

| Method | Endpoint | Purpose | Auth (if `DASHBOARD_API_KEY` set) | 
| ----- | ----- | ----- | ----- | 
| `GET` | `/health` | Returns `{ "status": "ok", "database": "postgres" | "sqlite" }` | None | 
| `GET` | `/` | Renders crisp light SaaS **SiftWire** dashboard | None | 
| `POST` | `/api/ingest/unsafe-url` | Store unsafe verdict (`201 Created`) | `X-API-Key` | 
| `POST` | `/api/ingest/safe-url` | Store safe verdict (`201 Created`) | `X-API-Key` | 
| `GET` | `/api/events?status=all|unsafe|safe&q=&limit=150` | Filtered verdicts + summary KPIs | None | 
| `DELETE` | `/api/events/<id>` | Delete a verdict record | `X-API-Key` | 
| `GET` | `/api/export.csv` | Download all events as `siftwire_events.csv` | None | 

## 6. Technology Stack

| Layer | Technology | Role | 
| ----- | ----- | ----- | 
| **Browser Extension** | Chrome Manifest V3, Vanilla JS, HTML/CSS | Static/dynamic DNR rules, tab-to-IP attribution, light SaaS popup & warning UI | 
| **Local Backend** | Python `3.11` (`>=3.10,<3.12`), Flask, `flask-cors`, `uv` | Capture control (`:5000`), ML inference & REST API (`:5001`) | 
| **Packet & Flow Engine** | Wireshark / `tshark`, Npcap (Windows), NFStream | Rolling `.pcap` capture & 31-feature extraction | 
| **ML & Data** | XGBoost, pandas, NumPy, joblib, scikit-learn | Flow classification, CICIDS2017 training & retraining | 
| **Cloud Dashboard** | Flask, Gunicorn, `psycopg[binary]`, PostgreSQL / SQLite | Persistent verdict storage, SaaS dashboard UI, CSV export | 
| **Testing** | Python `unittest` (`tests/test_core.py`) | Offline unit checks for config, syntax, manifest, normalization, CLI | 

## 7. Repository Structure

```
SiftWire/
├── pyproject.toml                  # uv project config (package = false, Python >=3.10,<3.12)
├── .python-version                 # Pins Python 3.11 for uv
├── requirements.txt                # Pip-compatible dependency list
├── render.yaml                     # Render Blueprint config (name: siftwire-dashboard)
├── .env.example                    # Environment variable template
├── config.py                       # Portable stdlib .env loader & auto tshark detection
├── start_siftwire.ps1              # One-command Windows launcher (-NoBridge supported)
├── ai_whole_pipeline.py            # Main API (:5001), PCAP watcher, NFStream, XGBoost, reloader, scheduler
├── tshark_service.py               # Capture control API (:5000) wrapping tshark
├── bridge_sender.py                # Authenticated verdict forwarder (X-API-Key, 30s timeout)
├── list_model_versions.py          # CLI reader for active & versioned model metadata
├── retrain_model.py                # Top-level wrapper invoking model_training/retrain_model.py
├── model_training/
│   └── retrain_model.py            # Duplicate-safe XGBoost trainer (--data-dir / --bootstrap)
├── dashboard/
│   ├── app.py                      # Dual Postgres/SQLite Flask API & dashboard server
│   ├── requirements.txt            # Minimal cloud deps (flask, gunicorn, psycopg[binary])
│   └── templates/
│       └── index.html              # Crisp light SaaS SiftWire dashboard UI
├── final_tskark_extension/         # Manifest V3 Chrome extension ("SiftWire" v1.0.0)
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html / popup.js
│   ├── blocked.html / blocked.js
│   ├── rules.json
│   └── icon.png
├── tests/
│   └── test_core.py                # Standard-library unittest suite
├── models/                         # Active & versioned XGBoost weights + .metrics.json
├── parent/                         # Per-domain JSON mappings (domain -> IP list)
├── alerts.csv / safe.csv           # Local verdict history CSVs
└── docs/                           # Setup guide & run notes

```

## 8. Local Setup with `uv`

### Prerequisites

* **`uv`** installed (`https://docs.astral.sh/uv/`) — automatically manages Python **3.11** and `.venv/` without manual activation

* **Wireshark with Tshark** (+ Npcap on Windows)

* **Google Chrome**

### Install & Configure

```
uv sync
copy .env.example .env

```

Edit `.env` if needed (check interface names with `tshark -D` for `TSHARK_IFACE`).

### Train the Active XGBoost Model

```
# Recommended: train on real CICIDS2017 CSVs
uv run python model_training/retrain_model.py --data-dir ./CICIDS2017

# Smoke test only (synthetic data — do not run after real training)
uv run python model_training/retrain_model.py --bootstrap

```

## 9. Running Locally & End-to-End Smoke Test

### Start All Services (One Command)

```
.\start_siftwire.ps1

```

*(Pass `-NoBridge` to run local-only without forwarding to your cloud dashboard.)*

### Load the Chrome Extension

1. Open `chrome://extensions/` → enable **Developer mode**.

2. Click **Load unpacked** → select `final_tskark_extension/`.

3. Click the **SiftWire** icon → **Start Capture**.

### Test a Manual Block End-to-End (PowerShell)

*(Note: in Windows PowerShell, `curl` aliases `Invoke-WebRequest`, so use `Invoke-RestMethod` or `curl.exe`.)*

```
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5001/block_manual" -ContentType "application/json" -Body '{"domain":"example.com"}'

```

Expected response:

```
blocked_ips_count blocked_parents_count message
----------------- --------------------- -------
                0                     3 Blocked Domain: example.com

```

Verify `example.com` appears under **Unsafe** on your SiftWire dashboard (`siftwire_bridge` badge, `High`, `0.99`, `Malicious Flow`), then click **Delete** to test authenticated deletion.

## 10. Deploying the Cloud Dashboard

1. **Push `dashboard/` and `render.yaml` to GitHub** (keep `.env`, `CICIDS2017/`, `flow_captures/`, and `*.pcap` out of Git).

2. **Create a free PostgreSQL database** on [**Neon**](https://www.google.com/search?q=https%3A%2F%2Fneon.tech%2F) (1 GB free, no card) or [**Supabase**](https://www.google.com/search?q=https%3A%2F%2Fsupabase.com%2F) (500 MB free, pauses after 1 week idle) and copy its `postgresql://...` connection string.

3. **Generate an API key:**

   ```
   python -c "import secrets; print(secrets.token_urlsafe(24))"
   
   ```

4. **Deploy `dashboard/` as a Web Service** on Render (manual Web Service), [**Pella**](https://www.pella.app/flask-hosting), or [**PythonAnywhere**](https://www.google.com/search?q=https%3A%2F%2Fwww.pythonanywhere.com%2F):

   * **Root Directory:** `dashboard`

   * **Build Command:** `pip install -r requirements.txt`

   * **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2`

   * **Env Vars:** `DATABASE_URL` = your Postgres URL, `DASHBOARD_API_KEY` = your generated key

5. **Verify health:** open `https://<your-app-url>/health` and confirm:

   ```
   { "status": "ok", "database": "postgres" }
   
   ```

6. **Connect local `bridge_sender.py`** in `.env`:

   ```
   BRIDGE_WEBSITE_BASE_URL=https://<your-app-url>
   BRIDGE_API_KEY=<same-key-as-DASHBOARD_API_KEY>
   BRIDGE_SOURCE_LABEL=siftwire_bridge
   
   ```

## 11. Testing & Verified Results

### Offline Unit Tests

```
uv run python -m unittest discover -s tests -v

```

### Verified Model Training & Auto-Retraining Runs (Windows Host, 2026-12-31)

| Version | Mode / Source | Rows (B/A) | Features | Accuracy | 
| ----- | ----- | ----- | ----- | ----- | 
| `20261231_205212` *(active)* | Real CICIDS2017 + live staged CSV | 200,000 / 200,000 | 31 | **98.62%** |
| `20261231_140454` | Real CICIDS2017 (`--data-dir ./CICIDS2017`) | 200,000 / 200,000 | 31 | **98.62%** | 
| `20261231_140520` | Synthetic smoke test (`--bootstrap`) | 500 / 500 | 31 | 99.60% *(synthetic)* | 
| `20261231_140907` | Autonomous `Scheduler` retrain (CICIDS2017 + live staged CSV) | 200,000 / 200,000 | 31 | **98.59%** | 

### Verified Runtime Pipeline Checks

* `ai_whole_pipeline.py` loaded XGBoost **once** at startup (zero worker reloads during `NFStreamer` processing) and served `200 OK` on `:5001`.

* `tshark_service.py` captured rolling 60s `.pcap` files on `Wi-Fi` and served `:5000`.

* `bridge_sender.py` streamed `example.com` (`0.99`, `High`, `Malicious Flow`, `siftwire_bridge`) to the live deployed dashboard.

## 12. Configuration Reference

All local variables are loaded from `.env` via `config.py` (no third-party `python-dotenv` required):

| Variable | Default | Description | 
| ----- | ----- | ----- | 
| `SAFEBROWSE_BASE_DIR` | `<repo root>` | Root directory for captures, CSVs, logs, `parent/`, and `models/` | 
| `SAFEBROWSE_MODEL_PATH` | `models/active/model_nfstream_features.json` | Active XGBoost JSON model | 
| `SAFEBROWSE_API_HOST` / `PORT` | `127.0.0.1` / `5001` | Local AI pipeline bind address | 
| `SAFEBROWSE_ALLOWED_ORIGINS` | `*` | Comma-separated CORS origins | 
| `SAFEBROWSE_API_TOKEN` | *(empty)* | Optional `X-API-Token` required for `/clear` and `/block_manual` | 
| `SAFEBROWSE_POLL_INTERVAL` | `6` | Seconds between `.pcap` folder scans | 
| `SAFEBROWSE_RELOAD_INTERVAL` | `60` | Seconds between model `mtime` checks | 
| `SAFEBROWSE_RETRAIN_INTERVAL` | `120` | Seconds between `training_data/staging/` checks | 
| `SAFEBROWSE_SCALE_MS_TO_US` | `false` | Multiply NFStream ms duration/IAT fields by `1000` | 
| `TSHARK_HOST` / `PORT` | `127.0.0.1` / `5000` | Capture service bind address | 
| `TSHARK_PATH` | Auto-detected | Explicit path to `tshark` executable | 
| `TSHARK_IFACE` | `Wi-Fi` | Interface passed to `tshark -i` | 
| `TSHARK_CAPTURE_DURATION` | `60` | Seconds per rolling `.pcap` capture | 
| `BRIDGE_WEBSITE_BASE_URL` | `http://127.0.0.1:8080` | Local or cloud dashboard base URL | 
| `BRIDGE_API_KEY` | *(empty)* | Sent as `X-API-Key` to cloud dashboard | 
| `BRIDGE_SOURCE_LABEL` | `siftwire_bridge` | `source` field attached to forwarded verdicts | 
| `BRIDGE_CHECK_INTERVAL` | `2` | Seconds between local API polls | 
| `DATABASE_URL` *(cloud)* | *(empty → SQLite)* | PostgreSQL connection string for `dashboard/app.py` | 
| `DASHBOARD_API_KEY` *(cloud)* | *(empty)* | Protects cloud ingest and `DELETE` endpoints | 

## 13. Limitations & Troubleshooting

* **`curl` header error on Windows PowerShell:** PowerShell aliases `curl` to `Invoke-WebRequest`. Use `Invoke-RestMethod` or `curl.exe`.

* **`401 Unauthorized` from cloud dashboard:** Ensure `BRIDGE_API_KEY` in local `.env` matches `DASHBOARD_API_KEY` on your cloud host exactly.

* **`Read timed out` on first bridge request:** Free-tier cloud hosts sleep when idle; `bridge_sender.py` uses `timeout=30` to wait out cold starts.

* **No hardcoded personal path assumptions in code:** If `test_config_defaults_are_portable` flags a local username in `config.BASE_DIR`, that only reflects the local user directory path where the repo is cloned—`config.py` contains no hardcoded usernames.

* **In-memory bridge deduplication:** Restarting `bridge_sender.py` clears `sent_unsafe`/`sent_safe` and re-sends rows still in `alerts.csv`. Remove test rows (e.g., `example.com`) from `alerts.csv` after smoke testing.

## Setup & Repository Hygiene

- For step-by-step installation, deployment, and verification commands, see [SETUP.md](https://www.google.com/search?q=SETUP.md).
- Keep `.env`, `.env.*` (except `.env.example`), `parent/`, `safe.csv`, `alerts.csv`, `*.db`, `final_tskark_extension/_metadata/`, `models/versions/`, `models/active/*.json`, `test_dummy*.csv`, and `nfstream_test_output.csv` untracked in Git.
