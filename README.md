# SiftWire

**Real-time network flow intrusion detection and browser-level domain blocking using Tshark, NFStream, XGBoost, and a Manifest V3 Chrome Extension.**

SiftWire captures live network traffic into rolling `.pcap` files, extracts 31 statistical flow features with NFStream, classifies each flow as **Benign** (`0`) or **Attack** (`1`) using an XGBoost binary classifier (`xgboost.XGBClassifier`), attributes raw IP flows back to parent browser domains, and enforces blocking directly in Chrome via `declarativeNetRequest`. An optional forwarding bridge streams detected domains and probability-based risk scores to a self-hosted Flask dashboard backed by SQLite or PostgreSQL.

---

## Table of Contents

- [Problem Statement & Solution Overview](#problem-statement--solution-overview)
- [Key Features](#key-features)
- [Application Preview](#application-preview)
- [Technical Architecture](#technical-architecture)
  - [System Architecture](#system-architecture)
  - [End-to-End Sequence Diagram](#end-to-end-sequence-diagram)
  - [Component Architecture](#component-architecture)
  - [Data Flow Diagram](#data-flow-diagram)
  - [Database ER Diagram](#database-er-diagram)
  - [Deployment Architecture](#deployment-architecture)
- [How It Works Under the Hood](#how-it-works-under-the-hood)
  - [1. Rolling Packet Capture (`tshark_service.py`)](#1-rolling-packet-capture-tshark_servicepy)
  - [2. Flow Extraction & 31-Feature Mapping (`run_nfstream`)](#2-flow-extraction--31-feature-mapping-run_nfstream)
  - [3. Parent-Domain Attribution (`add_parent_mapping` / `process_csv`)](#3-parent-domain-attribution-add_parent_mapping--process_csv)
  - [4. XGBoost Classification & Model Artifacts](#4-xgboost-classification--model-artifacts)
  - [5. Autonomous Retraining, Promotion Gating & Hot Reloading](#5-autonomous-retraining-promotion-gating--hot-reloading)
  - [6. Browser Enforcement (Manifest V3 Extension)](#6-browser-enforcement-manifest-v3-extension)
  - [7. Cloud Bridge & Self-Hosted Dashboard](#7-cloud-bridge--self-hosted-dashboard)
- [API Reference](#api-reference)
  - [Tshark Capture Service (`127.0.0.1:5000`)](#tshark-capture-service-1270015000)
  - [AI Pipeline API (`127.0.0.1:5001`)](#ai-pipeline-api-1270015001)
  - [Cloud Dashboard & Ingestion API (`:8080` / `$PORT`)](#cloud-dashboard--ingestion-api-8080--port)
- [Technology Stack](#technology-stack)
- [Repository Structure](#repository-structure)
- [Setup and Installation](#setup-and-installation)
- [Usage Guide / Demo Walkthrough](#usage-guide--demo-walkthrough)
- [Testing and Verification](#testing-and-verification)
- [Configuration Reference](#configuration-reference)
- [Limitations and Future Improvements](#limitations-and-future-improvements)
- [Additional Documentation and Resources](#additional-documentation-and-resources)

---

## Problem Statement & Solution Overview

Traditional browser-based URL blocklists rely on known indicators of compromise (phishing domains, URLhaus feeds, or known ad trackers) and cannot detect novel or encrypted-session malicious behavior based purely on network flow dynamics. Conversely, offline packet-level IDS tools typically emit raw destination IP addresses rather than actionable browser domains, making automated browser enforcement difficult on modern shared-IP CDN infrastructure.

SiftWire bridges both gaps with a three-layer architecture:

1. **Static & Feed-Based Blocking (Browser Edge):** The Manifest V3 extension (`final_tskark_extension/`) pulls public threat feeds, blocks known redirector/shortener patterns, and blocks selected ad/tracker domains immediately via Chrome `declarativeNetRequest`.
2. **ML-Based Flow Detection (Local Host):** `tshark_service.py` records rolling packet captures, while `ai_whole_pipeline.py` uses NFStream (`NFStreamer(..., statistical_analysis=True)`) with enforced timeout protection to derive 31 CICIDS2017-aligned flow features and scores them with an XGBoost classifier.
3. **Domain Attribution & Feedback Loop (Local ↔ Cloud):** Using `chrome.webRequest.onResponseStarted`, the extension posts `{parent, source}` mappings to the local engine so IP-level flow alerts can be promoted to parent domain blocks. An optional bridge (`bridge_sender.py`) forwards unsafe and safe domains along with `predict_proba` risk scores to a Flask + SQLite/PostgreSQL dashboard (`dashboard/app.py`).

### Design Principles

- **Portable, zero-dependency config loading:** `config.py` parses `.env` with standard-library I/O (no `python-dotenv` dependency) and resolves paths relative to `SAFEBROWSE_BASE_DIR` / `PROJECT_ROOT`.
- **Safe Windows multiprocessing:** XGBoost model loading is deferred to `load_initial_model()` inside `if __name__ == "__main__":` in `ai_whole_pipeline.py` so worker processes spawned by `NFStreamer` do not re-load the model on module import.
- **Dual-mode persistence for the dashboard:** `dashboard/app.py` connects to PostgreSQL when `DATABASE_URL` starts with `postgres://` or `postgresql://`, and automatically falls back to local SQLite (`dashboard/siftwire.db`) when unset.

---

## Key Features

| Feature | Implementation Details |
| :--- | :--- |
| **Rolling PCAP Capture** | `tshark_service.py` exposes a Flask control API on `127.0.0.1:5000` that spawns `tshark -i <iface> -a duration:<N> -w capture_<timestamp>.pcap` in a daemon loop thread (`TSHARK_CAPTURE_DURATION` defaults to `60`s). |
| **NFStream 31-Feature Extraction** | `run_nfstream()` in `ai_whole_pipeline.py` reads `.pcap` files using `NFStreamer(source=pcap_file, statistical_analysis=True)` wrapped in `_run_with_timeout()` (`ThreadPoolExecutor(max_workers=1)`) and maps counters, packet lengths, rates, IATs, TCP flags, bulk approximations, and subflow counts into 31 CICIDS2017-compatible columns. |
| **XGBoost Flow Classifier** | `model_training/retrain_model.py` trains `xgboost.XGBClassifier` (`n_estimators=200`, `max_depth=8`, `learning_rate=0.1`, `subsample=0.8`, `objective="binary:logistic"`, `eval_metric="logloss"`), saving versioned `.json` models and `.metrics.json` reports under `models/versions/`. |
| **Metric-Gated Promotion** | `_should_promote_model()` and `_metric_value()` compare candidate Attack F1 (primary) and accuracy (tie-breaker) against `models/active/model_nfstream_features.metrics.json`, prevent synthetic bootstrap models from overwriting real models, and support `--force-promote` overrides. |
| **Synthetic Bootstrap Mode** | `--bootstrap` generates 500 synthetic Benign (`N(10, 4)`) and 500 synthetic Attack (`N(80, 20)`) samples across the 31 features strictly for smoke testing without the CICIDS2017 dataset. |
| **Parent-Domain Attribution** | `background.js` listens to `chrome.webRequest.onResponseStarted` (`main_frame`, `xmlhttprequest`) and posts `{parent, source}` to `POST /parent`. `ai_whole_pipeline.py` resolves additional IPs via `socket.gethostbyname_ex` and persists JSON mappings in `parent/<parent>.json`. |
| **Probability Risk Scoring** | `ai_whole_pipeline.py` tracks in-memory `blocked_scores` (max attack probability) and `safe_scores` from `model.predict_proba(X)` and exposes `"scores": {...}` alongside existing keys on `/alerts`, `/safe_urls`, and `/safe_flows` without altering CSV schemas. |
| **Autonomous Retraining & Hot Reload** | `Scheduler` checks `training_data/staging/` every `SAFEBROWSE_RETRAIN_INTERVAL` (`120`s), merges staged pseudo-labeled CSVs into `training_data/<timestamp>/merged_training.csv`, and invokes `model_training/retrain_model.py`. `ModelReloader` polls `MODEL_PATH` mtime every `SAFEBROWSE_RELOAD_INTERVAL` (`60`s) and atomically swaps `model`. |
| **Manifest V3 Browser Blocking** | `final_tskark_extension/background.js` manages dynamic `declarativeNetRequest` rules across disjoint ID ranges: `1–5000` (external threat feeds capped at 1,800 URLs, redirector patterns, ad/tracker blocks) and `>= 10000` (local AI-flagged domains/IPs, capped at 15,000 rules). Toggle off removes both ranges. |
| **Self-Hosted Cloud Dashboard** | `dashboard/app.py` serves a single-page HTML dashboard (`dashboard/templates/index.html`) with 10s auto-refresh, status/search filtering, manual event ingestion, deletion, and CSV export (`/api/export.csv`), deployed via `render.yaml` (`gunicorn`). |

---

## Application Preview

The repository contains one visual branding asset:

- `final_tskark_extension/icon.png` — Chrome extension icon (128px slot declared in `manifest.json`).

**Screenshots currently missing from the repository.** To complete this section, capture and commit the following screenshots (e.g., under `docs/screenshots/`):

1. Extension popup (`final_tskark_extension/popup.html`) showing both *Protection Active* and *Capturing & Analyzing...* states.
2. Blocked warning page (`final_tskark_extension/blocked.html`) with the *Visit Anyways* bypass drawer expanded.
3. Cloud dashboard (`dashboard/templates/index.html`) populated with ingested unsafe and safe domain events.
4. Terminal output showing `tshark_service.py`, `ai_whole_pipeline.py`, and `bridge_sender.py` running concurrently.

---

## Technical Architecture

### System Architecture

```mermaid
flowchart TB
    subgraph Browser["Chrome Browser (Manifest V3 Extension)"]
        Popup["popup.html / popup.js"]
        SW["background.js (Service Worker)"]
        DNR["declarativeNetRequest Engine"]
        BlockPage["blocked.html / blocked.js"]
    end

    subgraph Feeds["External Threat Feeds"]
        TF["OpenPhish, URLhaus, Phishunt, PhishStats, Phishing.Database"]
    end

    subgraph LocalHost["Local Host Services"]
        Tshark["tshark_service.py (Flask :5000)"]
        CLI["tshark CLI"]
        PCAP[("flow_captures/*.pcap")]
        Pipeline["ai_whole_pipeline.py (Flask :5001)"]
        NF["NFStream (31-Feature Mapper + Timeout)"]
        XGB["XGBoost Model (models/active/*.json)"]
        Store[("Local State: alerts.csv, safe.csv, parent/*.json, training_data/")]
        Retrain["model_training/retrain_model.py (F1/Acc Gate)"]
        Bridge["bridge_sender.py (Optional)"]
    end

    subgraph Cloud["Cloud / Self-Hosted Dashboard"]
        Dash["dashboard/app.py (Flask :8080 / gunicorn)"]
        DB[("SQLite (siftwire.db) or PostgreSQL (DATABASE_URL)")]
    end

    TF -->|"HTTPS fetch (every 360m)"| SW
    Popup -->|"chrome.runtime.sendMessage"| SW
    SW -->|"POST /start_capture, /stop_capture"| Tshark
    Tshark -->|"subprocess.Popen"| CLI
    CLI -->|"Writes rolling PCAPs"| PCAP
    PCAP -->|"Polls every 6s"| Pipeline
    Pipeline --> NF
    NF -->|"merged_output.csv"| XGB
    XGB -->|"predict + predict_proba"| Store
    Store -->|"Pseudo-labeled CSVs"| Retrain
    Retrain -->|"Promotes if gate passes"| XGB
    SW -->|"POST /parent (webRequest)"| Pipeline
    SW -->|"GET /unsafe_urls, /safe_urls, /unsafe_ips, /safe_ips (8s)"| Pipeline
    SW --> DNR
    DNR -->|"redirect"| BlockPage
    BlockPage -->|"bypass msg"| SW
    Bridge -->|"GET /alerts, /safe_urls (2s)"| Pipeline
    Bridge -->|"POST /api/ingest/unsafe-url & safe-url"| Dash
    Dash --> DB
```

### End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    actor User
    participant Popup as Extension Popup
    participant SW as background.js
    participant TS as tshark_service.py (:5000)
    participant AI as ai_whole_pipeline.py (:5001)
    participant FS as flow_captures/ & parent/
    participant BR as bridge_sender.py
    participant DB as dashboard/app.py (:8080)

    User->>Popup: Click "Start Capture"
    Popup->>SW: sendMessage({cmd: "start_capture"})
    SW->>TS: POST /start_capture
    TS-->>SW: 200 {"message": "Started capturing"}
    SW->>SW: startPolling() (alarm every 8s)

    loop While browsing
        SW->>AI: POST /parent {parent, source} (onResponseStarted)
        AI->>FS: Write parent/<domain>.json (+ DNS IPs)
    end

    loop Every 60s capture window
        TS->>FS: Write capture_YYYY-MM-DD_HH-MM-SS.pcap
    end

    loop Watcher (every 6s)
        AI->>FS: Detect ready .pcap -> copy to isolated_dir
        AI->>AI: run_nfstream() (_run_with_timeout) -> 31-feature CSV
        AI->>AI: XGBoost.predict(X) + predict_proba(X)
        AI->>FS: Map IP -> parent domain; append alerts.csv / safe.csv
        AI->>FS: Stage .labeled.csv in training_data/staging/
        AI->>FS: Move .pcap to flow_captures/processed/ (retry on failure)
    end

    loop Extension poll (every 8s)
        SW->>AI: GET /unsafe_urls, /safe_urls, /unsafe_ips, /safe_ips
        AI-->>SW: JSON domain/IP lists (+ scores)
        SW->>SW: Replace dynamic DNR rules (id >= 10000 if enabled)
    end

    opt Cloud Bridge Running
        BR->>AI: GET /alerts, /safe_urls (every 2s)
        AI-->>BR: blocked_parents, safe_urls, scores
        BR->>DB: POST /api/ingest/unsafe-url & safe-url (X-API-Key optional)
        DB-->>BR: 201 {"status": "stored", "event": {...}}
    end
```

### Component Architecture

| Component | Entry Point / Path | Responsibility |
| :--- | :--- | :--- |
| **Configuration Layer** | `config.py` | Dependency-free `.env` loader, path resolution, `tshark` auto-detection, typed env getters. |
| **Packet Capture API** | `tshark_service.py` | Threaded `tshark` subprocess lifecycle management over HTTP (`:5000`). |
| **AI Detection & API Engine** | `ai_whole_pipeline.py` | Orchestrates 4 execution contexts: Flask API thread (`:5001`), `watcher_loop()` (main thread), `ModelReloader` daemon thread (`60`s), and `Scheduler` daemon thread (`120`s). |
| **Model Trainer** | `model_training/retrain_model.py` (root wrapper: `retrain_model.py`) | Loads CICIDS2017 and/or staged pseudo-labeled CSVs (or `--bootstrap`), balances classes, trains XGBoost, applies F1/accuracy promotion gating, and writes versioned/active artifacts. |
| **Model Inspector** | `list_model_versions.py` | CLI reader for active and versioned `*.metrics.json` files. |
| **Browser Extension** | `final_tskark_extension/` | Manifest V3 extension combining public threat feeds, redirect/ad blocks, `webRequest` parent-IP reporting, and dynamic AI-driven DNR blocking. |
| **Cloud Bridge** | `bridge_sender.py` | Polls local `:5001` every `2`s and forwards unseen unsafe and safe domains with probability-mapped risk levels to the dashboard API. |
| **Cloud Dashboard** | `dashboard/app.py`, `dashboard/templates/index.html` | Flask web UI + REST API with dual SQLite/PostgreSQL backend, API-key guard on mutating routes, and CSV export. |

### Data Flow Diagram

```mermaid
flowchart LR
    Raw["Network Interface Traffic"] -->|"tshark -a duration:60"| PCAP["capture_*.pcap"]
    PCAP -->|"NFStreamer + _run_with_timeout"| RawDF["NFStream Flow DataFrame"]
    RawDF -->|"31-column mapping (+ optional ms→µs scale)"| CSV["cicflow_output/merged_output.csv"]
    CSV -->|"fillna(0), inf→0, float32"| X["Feature Matrix X (N × 31)"]
    X -->|"XGBClassifier.predict + predict_proba"| Pred["Predictions (0/1) & Probabilities"]

    WebReq["chrome.webRequest.onResponseStarted"] -->|"POST /parent"| ParentJSON["parent/<domain>.json"]
    ParentJSON --> Attr["IP → Parent Domain Resolution"]
    Pred --> Attr

    Attr -->|"pred == 1"| Alerts["alerts.csv + blocked_parents / blocked_ips / blocked_scores"]
    Attr -->|"pred == 0"| Safe["safe.csv + safe_parents / safe_ips / safe_scores"]
    Pred --> Pseudo["training_data/staging/*.labeled.csv"]
    Pseudo -->|"Scheduler (120s)"| Merged["training_data/<ts>/merged_training.csv"]
    Merged -->|"retrain_model.py (gated)"| NewModel["models/active/model_nfstream_features.json"]

    Alerts --> ExtDNR["Chrome DNR Rules (id >= 10000)"]
    Alerts --> BridgeFwd["bridge_sender.py → Dashboard API"]
    Safe --> BridgeFwd
```

### Database ER Diagram

The local pipeline (`ai_whole_pipeline.py`) uses flat CSV and JSON files (`alerts.csv`, `safe.csv`, `parent/*.json`). The Cloud Dashboard (`dashboard/app.py`) uses a single relational table (`events`) in SQLite or PostgreSQL:

```mermaid
erDiagram
    EVENTS {
        int id PK "SERIAL (PostgreSQL) / INTEGER AUTOINCREMENT (SQLite)"
        text url "NOT NULL"
        text domain "NOT NULL — indexed (idx_events_domain)"
        float risk_score "NOT NULL DEFAULT 0.0, clamped [0.0, 1.0]"
        text risk_level "NOT NULL DEFAULT 'Low' — indexed (idx_events_risk)"
        text category "NOT NULL DEFAULT 'Benign Flow'"
        text source "NOT NULL DEFAULT 'siftwire_bridge'"
        text detected_at "NOT NULL (ISO-8601 UTC string)"
        text created_at "NOT NULL (ISO-8601 UTC string)"
    }
```

- **Indexes:** `idx_events_domain ON events(domain)` and `idx_events_risk ON events(risk_level)`.
- **Schema creation:** `init_db()` runs automatically on module import in `dashboard/app.py`. No external migration tool (e.g., Alembic) is configured.

### Deployment Architecture

Only the cloud dashboard defines a deployment manifest (`render.yaml`):

```mermaid
flowchart LR
    subgraph UserMachine["User Machine (Local)"]
        Ext["Chrome Extension (MV3)"]
        TS["tshark_service.py (:5000)"]
        AI["ai_whole_pipeline.py (:5001)"]
        BR["bridge_sender.py"]
        Ext <--> TS
        Ext <--> AI
        BR --> AI
    end

    subgraph Render["Render Web Service (render.yaml)"]
        Gunicorn["gunicorn app:app --bind 0.0.0.0:$PORT --workers 2"]
        Flask["dashboard/app.py (Python 3.11.9)"]
        Gunicorn --> Flask
    end

    subgraph ManagedDB["Optional Managed PostgreSQL"]
        PG[("Neon / Supabase PostgreSQL via DATABASE_URL")]
    end

    BR -->|"HTTPS POST /api/ingest/* (X-API-Key)"| Gunicorn
    Flask -->|"psycopg[binary] (if DATABASE_URL set)"| PG
    Flask -.->|"Fallback if unset"| SQLite[("Local dashboard/siftwire.db")]
```

Note: `neon.ts` and `package.json` (`@neon/config`, `@neon/env`) are present in the root directory to configure Neon branching policies (`ttl: "7d"` for new non-default branches, `auth: false`).

---

## How It Works Under the Hood

### 1. Rolling Packet Capture (`tshark_service.py`)

When `POST /start_capture` is received, a daemon thread loops while `is_running` is `True`, writing sequential packet captures named `capture_YYYY-MM-DD_HH-MM-SS.pcap` into `config.FLOW_CAPTURE_DIR` using:

```text
<TSHARK_EXE> -i <TSHARK_IFACE> -a duration:<TSHARK_CAPTURE_DURATION> -w <output_file>
```

Before `watcher_loop()` in `ai_whole_pipeline.py` touches a `.pcap` file, `is_file_ready()` verifies two conditions:
1. File modification age is at least `2` seconds (`time.time() - os.path.getmtime(filepath) >= 2`).
2. `os.rename(filepath, filepath)` succeeds without raising `OSError` (used as a Windows exclusive-lock check against active `tshark` writes).

Ready `.pcap` files are copied into an isolated directory (`<stem>_dir/`) before NFStream runs, processed into `cicflow_output/merged_output.csv`, and then moved to `flow_captures/processed/` (up to 5 retry attempts with 1-second sleep). On failure (`all_processed_ok == False`), `seen.add(base)` is skipped so the file remains eligible for retry on subsequent watcher cycles.

### 2. Flow Extraction & 31-Feature Mapping (`run_nfstream`)

Implementation: `ai_whole_pipeline.py`.

NFStream executes `NFStreamer(source=pcap_file, statistical_analysis=True).to_pandas()` inside `_run_with_timeout()` using `ThreadPoolExecutor(max_workers=1)` with non-blocking shutdown on timeout (`SAFEBROWSE_NFSTREAM_TIMEOUT`, default `180`s). If extraction stalls past the timeout, the error is written to `logs/last_nfstream.log` and `run_nfstream()` returns `(False, "nfstream-timeout: <pcap>")`.

Let `time_scale = 1000.0 if SCALE_MS_TO_US else 1.0`, and let:

$$\text{duration\_sec} = \begin{cases} 0.001 & \text{if } \text{bidirectional\_duration\_ms} = 0 \\ \text{bidirectional\_duration\_ms} / 1000.0 & \text{otherwise} \end{cases}$$

| # | Model Feature Name | NFStream Source / Formula |
| :--- | :--- | :--- |
| 1 | `Flow Duration` | `bidirectional_duration_ms * time_scale` |
| 2–3 | `Total Fwd Packets`, `Total Backward Packets` | `src2dst_packets`, `dst2src_packets` |
| 4–5 | `Total Length of Fwd Packets`, `Total Length of Bwd Packets` | `src2dst_bytes`, `dst2src_bytes` |
| 6–8 | `Fwd Packet Length Mean / Max / Min` | `src2dst_mean_ps`, `src2dst_max_ps`, `src2dst_min_ps` |
| 9–11 | `Bwd Packet Length Mean / Max / Min` | `dst2src_mean_ps`, `dst2src_max_ps`, `dst2src_min_ps` |
| 12 | `Flow Bytes/s` | `(src2dst_bytes + dst2src_bytes) / duration_sec` |
| 13 | `Flow Packets/s` | `(src2dst_packets + dst2src_packets) / duration_sec` |
| 14–16 | `Flow IAT Mean / Max / Min` | `bidirectional_{mean,max,min}_piat_ms * time_scale` |
| 17–18 | `Fwd IAT Mean`, `Bwd IAT Mean` | `src2dst_mean_piat_ms * time_scale`, `dst2src_mean_piat_ms * time_scale` |
| 19–24 | `FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG Flag Count` | `bidirectional_{fin,syn,rst,psh,ack,urg}_packets` |
| 25 | `Average Packet Size` | `(src2dst_bytes + dst2src_bytes) / max(src2dst_packets + dst2src_packets, 1)` |
| 26–27 | `Fwd Avg Bytes/Bulk`, `Bwd Avg Bytes/Bulk` | `src2dst_bytes / max(src2dst_packets, 1)`, `dst2src_bytes / max(dst2src_packets, 1)` |
| 28–31 | `Subflow Fwd/Bwd Packets`, `Subflow Fwd/Bwd Bytes` | Aliased directly to `src2dst_*` / `dst2src_*` totals |

Tracking metadata columns (`src_ip`, `dst_ip`, `src_port`, `dst_port`) are appended to `merged_output.csv` for downstream domain attribution, while the classifier consumes strictly the 31 feature columns coerced with `pd.to_numeric(..., errors="coerce").fillna(0)`, `inf/-inf -> 0`, and cast to `float32`.

> **Unit alignment note:** CICIDS2017 CSVs store duration and IAT features in microseconds, while NFStream outputs milliseconds. By default `SAFEBROWSE_SCALE_MS_TO_US=false`. Set it to `true` in `.env` if your active model was trained on unscaled CICIDS2017 microsecond units.

### 3. Parent-Domain Attribution (`add_parent_mapping` / `process_csv`)

Implementation: `ai_whole_pipeline.py`.

1. The Chrome extension observes HTTP(S) responses (`main_frame` and `xmlhttprequest`) via `chrome.webRequest.onResponseStarted` and posts `{"parent": "<hostname without www.>", "source": "<server IP>"}` to `POST /parent`.
2. `add_parent_mapping()` stores the raw `source` and expands it via `socket.gethostbyname_ex(source_ip_or_host)` into `parent/<sanitized_parent>.json`.
3. During `process_csv()`, each flow row extracts an explicit URL/host column (if present via `find_url_column()`) or falls back to `dst_ip`. Reverse DNS (`ip_to_hostname()`) is intentionally disabled (always returns `None`).
4. Resolution order:
   - Exact IP/source match inside loaded `parent/*.json` mappings.
   - If the observable looks like a domain (`is_probably_domain()`), exact match or suffix match (`url_or_ip.endswith("." + p)`).
   - Fallback to the raw IP/observable.
5. Normalization (`normalize_observable()`) lowercases hostnames containing alphabetic characters and strips any leading `www.`.
6. **Precedence & scoring:** Attack findings (`pred == 1`) remove the domain/IP from `safe_parents`/`safe_ips`, add it to `blocked_parents`/`blocked_ips`, and record the maximum attack probability in `blocked_scores`. Benign findings (`pred == 0`) are added to safe sets and `safe_scores` only if not already in blocked sets.

### 4. XGBoost Classification & Model Artifacts

Implementation: `model_training/retrain_model.py`.

Model hyperparameters:

```python
XGBClassifier(
    n_estimators=200,
    max_depth=8,
    learning_rate=0.1,
    subsample=0.8,
    objective="binary:logistic",
    eval_metric="logloss",
    random_state=random_state,  # default: 42
    n_jobs=-1,
)
```

Dataset preparation and balancing:
- Label normalization: `0` if `Label.strip().lower() == "benign"`, else `1` (Attack).
- Class balancing (`_balance_rows`): downsamples each class without replacement to `min(len(class), min(max_per_class, max(len(idx_b), len(idx_a))))`. Default `max_per_class=200000`.
- Train/test split: `train_test_split(..., test_size=0.25, random_state=42, stratify=y)`.

#### Recorded Model Metrics (from repository artifacts)

The repository commits metrics metadata in `models/active/model_nfstream_features.metrics.json` (version `20261231_205212`, `synthetic_bootstrap: false`) and a 78-vs-31 feature comparison in `comparison_results.json`. The binary model file itself (`models/active/model_nfstream_features.json`) is excluded by `.gitignore` and **must be trained or supplied locally**.

| Metric | Active Model Metrics (`models/active/model_nfstream_features.metrics.json`) | Feature Comparison Model A (`comparison_results.json`) | Feature Comparison Model B (`comparison_results.json`) |
| :--- | :--- | :--- | :--- |
| Features | 31 | 78 | 31 |
| Dataset Rows (B / A) | 200,000 / 200,000 (300k train / 100k test) | — `[NOT VERIFIED]` | — `[NOT VERIFIED]` |
| Accuracy | `0.9862` (`round(0.98625, 4)`) | `0.99898` | `0.98584` |
| Attack Precision / Recall / F1 | `0.9835` / `0.9891` / `0.9863` | `0.99895` / `0.99898` / `0.99889` (overall) | `0.98635` / `0.98584` / `0.98550` (overall) |
| Confusion Matrix `[[TN, FP], [FN, TP]]` | `[[49172, 828], [547, 49453]]` | — `[NOT VERIFIED]` | — `[NOT VERIFIED]` |
| Historical Files | 8 CICIDS2017 CSVs + 82 `merged_training.csv` entries | — `[NOT VERIFIED]` | — `[NOT VERIFIED]` |

### 5. Autonomous Retraining, Promotion Gating & Hot Reloading

- **Pseudo-labeling:** After scoring each CSV, `process_csv()` attaches `df["Label"] = ["Attack" if p == 1 else "BENIGN" for p in preds]` and copies the `.labeled.csv` file to `training_data/staging/`.
- **Scheduler thread:** Sleeps `SAFEBROWSE_RETRAIN_INTERVAL` (default `120`s). When staged CSVs exist, it concatenates them into `training_data/<YYYYMMDD_HHMMSS>/merged_training.csv`, deletes the staging files, and runs `[sys.executable, config.RETRAIN_SCRIPT_PATH]` synchronously, writing stdout/stderr to `model_training/retrain_run.log`.
- **Promotion gate (`_should_promote_model()`):**
  - Always saves the candidate model and metadata under `models/versions/`, recording `promoted_to_active` and `promotion_reason`.
  - Refuses to overwrite a real model with a `--bootstrap` synthetic model.
  - Allows a real model to replace a synthetic bootstrap model.
  - Compares **Attack F1** (primary) and **accuracy** (tie-breaker) against `models/active/model_nfstream_features.metrics.json`, updating `models/active/` only when the candidate meets or beats the active model (or when `--force-promote` is passed).
- **ModelReloader thread:** Checks `os.path.getmtime(MODEL_PATH)` every `SAFEBROWSE_RELOAD_INTERVAL` (default `60`s). When newer, it loads a fresh `XGBClassifier` and replaces the global `model` reference without restarting the API server.

> **Note:** Retraining still incorporates **self-generated pseudo-labels** when staged CSVs are present, so periodic evaluation against ground-truth labeled captures remains important.

### 6. Browser Enforcement (Manifest V3 Extension)

Implementation: `final_tskark_extension/background.js`.

Dynamic `declarativeNetRequest` rules are partitioned into non-overlapping ID ranges:

| Rule ID Range | Priority | Source | Action & Resource Types | Cap |
| :--- | :--- | :--- | :--- | :--- |
| `1–1800` | `1` | OpenPhish, URLhaus, Phishunt, PhishStats (`phish_score.csv`), Phishing.Database | Redirect to `/blocked.html` (`main_frame`) | 1,800 deduplicated URLs |
| `2001–2026` | `2` | Hardcoded shorteners/redirectors (`bit.ly`, `tinyurl.com`, `adf.ly`, `linkvertise.com`, `*://*/*?url=http*`) | Redirect to `/blocked.html` (`main_frame`) | 5 rules |
| `3001–3013` | `1` | Hardcoded ad/tracker domains (`doubleclick.net`, `googlesyndication.com`, `google-analytics.com`, `popads.net`, `propellerads.com`) | `block` (`script`, `image`, `xmlhttprequest`, `main_frame`, `sub_frame`) | 5 rules |
| `>= 10000` | `1` | Local AI Pipeline (`/unsafe_urls`, `/unsafe_ips`), polled every `8`s | Redirect to `/blocked.html` (`main_frame`, `sub_frame`) | 15,000 rules |

- **Unified toggle control:** Toggling protection off removes both threat-feed/ad/redirector rules (`1–5000`) and local AI rules (`>= 10000`); `applyTsharkBlockingRules()` skips re-adding rules while `enabled === false`. Toggling protection back on restores both rule sets.
- Threat-feed rules refresh on install, startup, and via a Chrome alarm every `360` minutes.
- Temporary domain bypass works via `blocked.html` → `blocked.js`, sending `{type: "bypass", url}` to `background.js` and persisting to `bypassedHosts` in `chrome.storage.local`.

### 7. Cloud Bridge & Self-Hosted Dashboard

- `bridge_sender.py` runs an infinite loop every `BRIDGE_CHECK_INTERVAL` (`2`s), fetching `GET /alerts` and `GET /safe_urls` from `BRIDGE_LOCAL_API_BASE`.
- Reads `blocked_parents` from `/alerts` and `safe_urls` from `/safe_urls`, along with per-domain `scores` dictionaries from `predict_proba()`.
- For unseen unsafe domains, posts to `POST <BRIDGE_WEBSITE_BASE_URL>/api/ingest/unsafe-url` with the domain's probability score (falling back to `0.99` when absent) and `riskLevel` computed by `_risk_level_for_score()`:
  - `High`: score `>= 0.7`
  - `Medium`: `0.4 <= score < 0.7`
  - `Low`: score `< 0.4`
- For unseen safe domains, posts to `POST <BRIDGE_WEBSITE_BASE_URL>/api/ingest/safe-url` (falling back to `0.0` / `Low`).
- Includes `X-API-Key: <BRIDGE_API_KEY>` when configured. `dashboard/app.py` clamps incoming `riskScore` into `[0.0, 1.0]`, derives `domain` via `extract_domain()` if omitted, and stores rows in the `events` table.

---

## API Reference

### Tshark Capture Service (`127.0.0.1:5000`)

Defined in `tshark_service.py`. CORS origins follow `SAFEBROWSE_ALLOWED_ORIGINS` (default `*`).

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/start_capture` | None | Starts background rolling `tshark` capture loop. |
| `POST` | `/stop_capture` | None | Stops loop and terminates active `tshark` subprocess. |
| `GET` | `/status` | None | Returns capture status, interface, folder, executable, and duration. |

**Example `GET /status` response:**

```json
{
  "running": false,
  "iface": "Wi-Fi",
  "folder": "/path/to/SiftWire/flow_captures",
  "tshark": "tshark",
  "duration_seconds": 60
}
```

### AI Pipeline API (`127.0.0.1:5001`)

Defined in `ai_whole_pipeline.py`. CORS origins follow `SAFEBROWSE_ALLOWED_ORIGINS`.

| Method | Endpoint | Auth | Purpose / Response Keys |
| :--- | :--- | :--- | :--- |
| `GET` | `/status` | None | Watch/CSV folders, blocked/safe parent counts, `model_last_updated`. |
| `GET` | `/alerts` | None | `{"blocked_parents": [...], "blocked_ips": [...], "scores": {...}}`. |
| `GET` | `/safe_flows` | None | `{"safe_parents": [...], "safe_ips": [...], "scores": {...}}` (minus blocked sets). |
| `GET` | `/unsafe_urls` | None | `{"unsafe_urls": [...]}` (domain alias for extension). |
| `GET` | `/safe_urls` | None | `{"safe_urls": [...], "scores": {...}}` (domain alias for extension & bridge). |
| `GET` | `/unsafe_ips` | None | `{"unsafe_ips": [...]}`. |
| `GET` | `/safe_ips` | None | `{"safe_ips": [...]}` (minus `blocked_ips`). |
| `GET` | `/parent_mappings` | None | Object mapping each parent domain to its list of source IPs/hosts. |
| `POST` | `/parent` | None | Saves `{ "parent": "example.com", "source": "1.2.3.4" }` or `{ "parent": "...", "sources": [...] }`. |
| `POST` | `/block_manual` | Optional `X-API-Token` | Manually blocks `{ "ip": "..." }` and/or `{ "domain": "..." }` and appends to `alerts.csv`. |
| `POST` | `/clear` | Optional `X-API-Token` | Clears in-memory sets and probability scores (`blocked_scores`, `safe_scores`), and deletes `alerts.csv` and `safe.csv`. |
| `GET` | `/last_nfstream_log` (alias: `/last_cicflow_log`) | None | Returns first 8,000 chars of `logs/last_nfstream.log` as `{"stdout": "...", "stderr": ""}`. |

**Example `POST /block_manual` request & response:**

```json
// Request
{ "domain": "malicious.example", "ip": "203.0.113.10" }

// Response (200 OK)
{
  "message": "Blocked IP: 203.0.113.10, Blocked Domain: malicious.example",
  "blocked_ips_count": 1,
  "blocked_parents_count": 1
}
```

If `SAFEBROWSE_API_TOKEN` is set and `X-API-Token` does not match, returns `401 {"error": "unauthorized"}`. If neither `ip` nor `domain` is provided, returns `400 {"error": "Provide 'ip' or 'domain'"}`.

### Cloud Dashboard & Ingestion API (`:8080` / `$PORT`)

Defined in `dashboard/app.py`. When `DASHBOARD_API_KEY` is configured, mutating endpoints require it via `X-API-Key` header or `?api_key=` query parameter.

| Method | Endpoint | Auth | Query / Body Parameters | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` | None | — | Renders `dashboard/templates/index.html`. |
| `GET` | `/health` | None | — | Returns `{"status": "ok", "database": "postgres" \| "sqlite"}`. |
| `POST` | `/api/ingest/unsafe-url` | Optional `X-API-Key` | JSON: `url` (req), `domain`, `riskScore` (`0.99`), `riskLevel` (`"High"`), `category` (`"Malicious Flow"`), `source`, `detectedAt` | Stores unsafe event (`201`). |
| `POST` | `/api/ingest/safe-url` | Optional `X-API-Key` | Same shape; defaults `riskScore=0.0`, `riskLevel="Low"`, `category="Benign Flow"` | Stores safe event (`201`). |
| `GET` | `/api/events` | None | `status` (`all`\|`unsafe`\|`safe`), `q` (search), `limit` (`1–500`, default `100`) | Returns `{summary, events}`. |
| `DELETE` | `/api/events/<int:event_id>` | Optional `X-API-Key` | Path param `event_id` | Deletes event (`200` or `404`). |
| `GET` | `/api/export.csv` | None | — | Downloads all events as `siftwire_events.csv`. |

**Example `POST /api/ingest/unsafe-url` payload (as sent by `bridge_sender.py`):**

```json
{
  "url": "http://example-bad.test",
  "domain": "example-bad.test",
  "riskScore": 0.94,
  "riskLevel": "High",
  "category": "Malicious Flow",
  "source": "siftwire_bridge",
  "detectedAt": "2026-12-31T17:22:00Z"
}
```

---

## Technology Stack

Versions below are taken directly from `pyproject.toml`, `requirements.txt`, `dashboard/requirements.txt`, `package.json`, `render.yaml`, and `.python-version`.

| Category | Technology | Version Constraint / Config | Source |
| :--- | :--- | :--- | :--- |
| **Runtime** | Python | `>=3.10,<3.12` (`.python-version`: `3.11`; Render: `3.11.9`) | `pyproject.toml`, `.python-version`, `render.yaml` |
| **Backend & API** | Flask, Flask-CORS | `flask>=3.0.0`, `flask-cors>=4.0.0` | `requirements.txt` |
| **Flow Extraction & Capture** | NFStream, Tshark (Wireshark CLI) | `nfstream>=6.5.0`, external `tshark` binary | `requirements.txt`, `config.py` |
| **ML & Data Processing** | XGBoost, scikit-learn, pandas, NumPy, joblib | `xgboost>=2.0.0`, `scikit-learn>=1.3.0`, `pandas>=2.0.0`, `numpy>=1.24.0`, `joblib>=1.3.0` | `requirements.txt` |
| **HTTP Client** | requests | `requests>=2.31.0` | `requirements.txt` |
| **Browser Extension** | Chrome Manifest V3 | Vanilla HTML/CSS/JS, `declarativeNetRequest`, `webRequest`, `alarms`, `storage`, `tabs` | `final_tskark_extension/manifest.json` |
| **Dashboard Server & DB** | Flask, Gunicorn, psycopg, SQLite | `flask>=3.0.0`, `gunicorn>=22.0.0`, `psycopg[binary]>=3.2.0`, stdlib `sqlite3` | `dashboard/requirements.txt`, `dashboard/app.py` |
| **Cloud Config Tooling** | `@neon/config`, `@neon/env` | `^1.20.2`, `^2.2.3` | `package.json` |
| **Testing** | Python `unittest` | Standard library | `tests/test_core.py` |
| **Packaging / Locking** | `uv` | `uv.lock` present (`[tool.uv] package = false`) | `pyproject.toml`, `uv.lock` |

---

## Repository Structure

```text
SiftWire/
├── .env.example                 # Environment variable template (incl. bridge & dashboard vars)
├── .python-version              # Targets Python 3.11
├── ai_whole_pipeline.py         # Main AI engine, NFStream mapper (+ timeout), predict_proba scores, Flask API (:5001)
├── bridge_sender.py             # Optional forwarding bridge (:5001 -> dashboard API, safe & unsafe + risk levels)
├── comparison_results.json      # Saved 78-feature vs 31-feature XGBoost comparison metrics
├── config.py                    # Centralized .env loader and portable configuration defaults
├── list_model_versions.py       # CLI utility to inspect active and versioned *.metrics.json files
├── neon.ts                      # Neon branch policy config (@neon/config)
├── package.json                 # Node dependencies for Neon config tooling
├── pyproject.toml               # Python project metadata and dependency constraints
├── render.yaml                  # Render web service deployment spec for dashboard/
├── requirements.txt             # Core Python runtime & training dependencies
├── retrain_model.py             # Root wrapper executing model_training/retrain_model.py
├── setup.md                     # Detailed setup walkthrough
├── start_siftwire.ps1           # Windows PowerShell launcher for capture, AI engine, and bridge
├── tshark_service.py            # Rolling Tshark capture control service (:5000)
├── dashboard/
│   ├── app.py                   # Self-hosted Flask dashboard & ingestion API (SQLite / PostgreSQL)
│   ├── requirements.txt         # Dashboard-only dependencies (flask, gunicorn, psycopg)
│   └── templates/index.html     # Single-page dashboard UI (10s auto-refresh, filtering, CSV export)
├── final_tskark_extension/
│   ├── manifest.json            # Chrome Manifest V3 descriptor
│   ├── background.js            # Threat feed updater, webRequest parent reporter, unified DNR toggle & rule sync
│   ├── popup.html / popup.js    # Extension toggle and capture start/stop controls
│   ├── blocked.html / blocked.js# Interstitial warning page with temporary domain bypass
│   ├── rules.json               # Empty static ruleset placeholder ([])
│   └── icon.png                 # Extension icon
├── model_training/
│   └── retrain_model.py         # XGBoost training/retraining CLI with F1/accuracy promotion gating & --force-promote
├── models/active/
│   └── model_nfstream_features.metrics.json  # Evaluation metrics for version 20261231_205212
├── tests/
│   └── test_core.py             # Unit tests (config, compile, manifest, promotion gate, timeout, risk levels)
├── docs/                        # Setup, run notes, deprecated legacy docs/README.md
└── archive/                     # Legacy experiments, notebooks, debug scripts, and old logs
```

---

## Setup and Installation

### Prerequisites

- **Python `3.10` or `3.11`** (strictly `<3.12` per `pyproject.toml`).
- **Wireshark / Tshark** installed and available on `PATH` (or configured via `TSHARK_PATH`). On Windows, `config.py` also checks `C:\Program Files\Wireshark\tshark.exe`.
- **Packet capture permissions:** On Linux/macOS, grant non-root capture rights to `tshark` (or run with appropriate privileges); on Windows, install Npcap with Wireshark.
- **Google Chrome** (or Chromium-based browser supporting Manifest V3).
- **`uv`** (optional, required only if using `start_siftwire.ps1`).

### 1. Configure Environment

```bash
cp .env.example .env
```

Edit `.env` to set `TSHARK_IFACE` to your active network interface (find interface names with `tshark -D`). Optionally set `SAFEBROWSE_API_TOKEN` to protect `POST /clear` and `POST /block_manual`, and `BRIDGE_API_KEY` / `DASHBOARD_API_KEY` / `DATABASE_URL` when using the cloud dashboard.

### 2. Install Python Dependencies

Using `uv`:

```bash
uv sync
```

Or using `pip`:

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

For the optional dashboard service:

```bash
pip install -r dashboard/requirements.txt
```

### 3. Train or Bootstrap the XGBoost Model

Because `models/active/model_nfstream_features.json` is gitignored, `ai_whole_pipeline.py` will raise `FileNotFoundError` until a model file exists.

**Option A — Real CICIDS2017 training:**

```bash
python model_training/retrain_model.py --data-dir ./CICIDS2017 --max-per-class 200000
```

**Option B — Synthetic bootstrap (smoke testing only):**

```bash
python model_training/retrain_model.py --bootstrap
```

Add `--force-promote` to override metric-based promotion gating when intentionally replacing an active model.

Verify the saved model metadata:

```bash
python list_model_versions.py
```

### 4. Start Local Services

**Windows (PowerShell launcher, requires `uv`):**

```powershell
.\start_siftwire.ps1             # Starts tshark_service.py, ai_whole_pipeline.py, bridge_sender.py
.\start_siftwire.ps1 -NoBridge   # Starts only tshark_service.py and ai_whole_pipeline.py
```

**Cross-platform (separate terminals):**

```bash
# Terminal 1: Capture service (:5000)
python tshark_service.py

# Terminal 2: AI Pipeline API (:5001)
python ai_whole_pipeline.py

# Terminal 3 (Optional): Cloud Bridge
python bridge_sender.py

# Terminal 4 (Optional): Local Dashboard (:8080)
python dashboard/app.py
```

### 5. Load the Chrome Extension

1. Open `chrome://extensions/` in Chrome.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `final_tskark_extension/`.
4. Verify that the **SiftWire** icon appears and loads without manifest errors.

### 6. Cloud Dashboard Deployment (`render.yaml`)

`render.yaml` defines a Render Python web service rooted at `dashboard/`:
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2`
- Health check path: `/health`
- Environment: `PYTHON_VERSION=3.11.9`, auto-generated `DASHBOARD_API_KEY`, and `[CONFIGURATION REQUIRED]` `DATABASE_URL` (PostgreSQL connection string) for durable storage.

---

## Usage Guide / Demo Walkthrough

1. Verify both local services respond:

   ```bash
   curl http://127.0.0.1:5000/status
   curl http://127.0.0.1:5001/status
   ```

2. Click the **SiftWire** extension icon in Chrome, ensure **Protection Active** is toggled on, and click **Start Capture**.
3. Browse normally. The extension reports domain→IP pairs to `POST /parent`, `tshark_service.py` writes rolling 60-second `.pcap` files to `flow_captures/`, and `ai_whole_pipeline.py` classifies flows after each capture window closes.
4. Test blocking manually without waiting for an attack flow:

   ```bash
   curl -X POST http://127.0.0.1:5001/block_manual \
     -H "Content-Type: application/json" \
     -d '{"domain": "example.com"}'
   ```

   Within ~8 seconds, `background.js` syncs `/unsafe_urls` and redirects requests to `example.com` to `blocked.html`.
5. Click **Visit Anyways** → **Proceed to Site** on `blocked.html` to test temporary bypass, or clear the lists:

   ```bash
   curl -X POST http://127.0.0.1:5001/clear
   ```

   (Include `-H "X-API-Token: <token>"` if `SAFEBROWSE_API_TOKEN` is set.)
6. If running `dashboard/app.py`, open `http://127.0.0.1:8080` to inspect forwarded unsafe and safe events, filter/search, or download `siftwire_events.csv`.

---

## Testing and Verification

Run the unit test suite (imports runtime helpers when `.venv` dependencies are installed; falls back cleanly for stdlib-only runs):

```bash
python -m unittest discover -s tests -v
```

Check Chrome extension service-worker syntax:

```bash
node --check final_tskark_extension/background.js
```

### Verified Test Results (latest local run)

- `.venv\Scripts\python.exe -m unittest discover -s tests -v`: **10/10 passed** in `1.858s` (`OK`).
  - Covers portable config defaults, `.env` parsing, `py_compile` across all core Python modules, Manifest V3 validation, feature count alignment (`31`), live `normalize_observable` import, `--bootstrap` & `--force-promote` CLI flags, `test_ieee_paper_removed_from_package`, `test_model_promotion_gating`, and `test_nfstream_timeout_and_bridge_risk_levels`.
- `node --check final_tskark_extension\background.js`: passed (exit code `0`).

No automated end-to-end Chrome tests, linter configs, or CI workflows exist in the repository (`[NOT IMPLEMENTED]`).

---

## Configuration Reference

All variables below are documented in `.env.example` and loaded via `config.py` / `os.environ`.

| Variable | Required | Default | Used In | Description |
| :--- | :--- | :--- | :--- | :--- |
| `SAFEBROWSE_BASE_DIR` | No | Repository root | `config.py` | Root directory for runtime files (`flow_captures/`, `logs/`, `parent/`, CSVs, `training_data/`). |
| `SAFEBROWSE_MODEL_TRAINING_DIR` | No | `./model_training` | `config.py` | Directory containing `retrain_model.py` and `retrain_run.log`. |
| `SAFEBROWSE_MODELS_DIR` | No | `<BASE_DIR>/models` | `config.py` | Base directory for `active/` and `versions/`. |
| `SAFEBROWSE_MODEL_PATH` | No | `<MODELS_DIR>/active/model_nfstream_features.json` | `config.py` | Active XGBoost JSON model path. |
| `SAFEBROWSE_API_HOST` | No | `127.0.0.1` | `config.py` | Bind host for AI Pipeline Flask API. |
| `SAFEBROWSE_API_PORT` | No | `5001` | `config.py` | Bind port for AI Pipeline Flask API. |
| `SAFEBROWSE_ALLOWED_ORIGINS` | No | `*` | `config.py`, `ai_whole_pipeline.py`, `tshark_service.py` | Comma-separated CORS origins. |
| `SAFEBROWSE_API_TOKEN` | No | `""` (disabled) | `ai_whole_pipeline.py` | Optional token required via `X-API-Token` header on `POST /clear` and `POST /block_manual`. |
| `SAFEBROWSE_POLL_INTERVAL` | No | `6` | `ai_whole_pipeline.py` | Seconds between `watcher_loop()` scans of `flow_captures/`. |
| `SAFEBROWSE_NFSTREAM_TIMEOUT` | No | `180` | `ai_whole_pipeline.py` | Enforced timeout (seconds) around `NFStreamer.to_pandas()` via `_run_with_timeout()`. |
| `SAFEBROWSE_RELOAD_INTERVAL` | No | `60` | `ai_whole_pipeline.py` | Seconds between `ModelReloader` mtime checks. |
| `SAFEBROWSE_RETRAIN_INTERVAL` | No | `120` | `ai_whole_pipeline.py` | Seconds between `Scheduler` checks of `training_data/staging/`. |
| `SAFEBROWSE_KEEP_ISOLATED_DIR` | No | `false` | `ai_whole_pipeline.py` | Keep per-PCAP temporary working directories after processing. |
| `SAFEBROWSE_SAVE_NFSTREAM_LOGS` | No | `true` | `ai_whole_pipeline.py` | Write `logs/last_nfstream.log`. |
| `SAFEBROWSE_SCALE_MS_TO_US` | No | `false` | `ai_whole_pipeline.py` | Multiply NFStream duration/IAT fields by `1000.0` to match microsecond-trained models. |
| `TSHARK_HOST` | No | `127.0.0.1` | `tshark_service.py` | Bind host for capture service. |
| `TSHARK_PORT` | No | `5000` | `tshark_service.py` | Bind port for capture service. |
| `TSHARK_PATH` | No | Auto-detected | `config.py` | Explicit path to `tshark` executable. |
| `TSHARK_IFACE` | No | `Wi-Fi` | `tshark_service.py` | Network interface passed to `tshark -i`. |
| `TSHARK_CAPTURE_DURATION` | No | `60` | `tshark_service.py` | Rolling capture duration in seconds (`-a duration:<N>`). |
| `BRIDGE_LOCAL_API_BASE` | No | `http://<API_HOST>:<API_PORT>` | `bridge_sender.py` | Local AI pipeline base URL polled by bridge. |
| `BRIDGE_WEBSITE_BASE_URL` | No | `http://127.0.0.1:8080` | `bridge_sender.py` | Target dashboard base URL. |
| `BRIDGE_CHECK_INTERVAL` | No | `2` | `bridge_sender.py` | Polling interval in seconds. |
| `BRIDGE_SOURCE_LABEL` | No | `siftwire_bridge` | `bridge_sender.py` | `source` field sent in ingestion payloads. |
| `BRIDGE_API_KEY` | No | `""` | `bridge_sender.py` | Sent as `X-API-Key` header to the dashboard ingestion API. |
| `DATABASE_URL` | No | `""` (SQLite) | `dashboard/app.py` | PostgreSQL URI; falls back to SQLite when unset. |
| `DASHBOARD_DB_PATH` | No | `dashboard/siftwire.db` | `dashboard/app.py` | Local SQLite database file path. |
| `DASHBOARD_API_KEY` | No | `""` (disabled) | `dashboard/app.py`, `render.yaml` | Protects `POST /api/ingest/*` and `DELETE /api/events/<id>`. |
| `PORT` | No | `8080` | `dashboard/app.py`, `render.yaml` | Bind port for dashboard server. |

---

## Limitations and Future Improvements

### Known Implementation Limitations

- **Missing active model binary:** `models/active/model_nfstream_features.json` is gitignored and absent; users must train on CICIDS2017 or run `--bootstrap` before starting `ai_whole_pipeline.py`.
- **Self-reinforcing pseudo-labels:** `ai_whole_pipeline.py` stages model predictions back into `training_data/staging/` with no human review or confidence threshold, so periodic ground-truth evaluation is still recommended.
- **Unauthenticated read endpoints:** `GET /api/events`, `GET /api/export.csv` (dashboard), and most `GET` / `POST /parent` endpoints (`:5001`) do not enforce API keys/tokens.
- **In-memory probability scores:** `blocked_scores` and `safe_scores` are kept in memory only (not persisted in `alerts.csv` / `safe.csv`), so restarted sessions fall back to default scores (`0.99` / `0.0`) until new flows are classified.

### Planned / Future Improvements (`[FUTURE ENHANCEMENT]`)

- Add confidence thresholding or human-in-the-loop filtering before staging pseudo-labeled CSVs.
- Add automated API/integration tests, Chrome E2E checks, and GitHub Actions CI.
- Capture and commit UI screenshots under `docs/screenshots/`.

---

## Additional Documentation and Resources

- [setup.md](https://www.google.com/search?q=setup.md) — Step-by-step installation and troubleshooting notes.
- [docs/END\_TO\_END\_SETUP.md](https://www.google.com/search?q=docs%2FEND_TO_END_SETUP.md) — Extended end-to-end setup guide.
- [docs/PROJECT\_RUN\_NOTES.md](https://www.google.com/search?q=docs%2FPROJECT_RUN_NOTES.md) — Operational run notes.
- [docs/README.md](https://www.google.com/search?q=docs%2FREADME.md) — Deprecated legacy documentation *(contains outdated references to Java CICFlowMeter-4.0 and 20-minute retraining; carries a deprecation notice pointing here)*.