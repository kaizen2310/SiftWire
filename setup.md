# SiftWire Setup Guide

Complete step-by-step guide for installing, configuring, running, testing, and deploying **SiftWire** locally (Windows PowerShell, Linux, and macOS), loading the Manifest V3 Chrome extension, and connecting the self-hosted cloud dashboard.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Clone & Install Dependencies](#2-clone--install-dependencies)
3. [Configure `.env`](#3-configure-env)
4. [Train or Bootstrap the XGBoost Model](#4-train-or-bootstrap-the-xgboost-model)
5. [Start the Local Services](#5-start-the-local-services)
6. [Load the Chrome Extension (Manifest V3)](#6-load-the-chrome-extension-manifest-v3)
7. [Run or Deploy the Cloud Dashboard](#7-run-or-deploy-the-cloud-dashboard)
8. [Verify End-to-End](#8-verify-end-to-end)
9. [Run Automated Tests & Syntax Checks](#9-run-automated-tests--syntax-checks)
10. [Troubleshooting](#10-troubleshooting)
11. [Git Hygiene Checklist](#11-git-hygiene-checklist)

---

## 1. Prerequisites

- **Python `3.10` or `3.11`** (strictly `<3.12` per `pyproject.toml`; `.python-version` targets `3.11`).
- **Wireshark / Tshark** installed and available on `PATH` (or pointed to explicitly via `TSHARK_PATH`).
  - **Windows:** Install Wireshark with **Npcap** (choose *Install Npcap in WinPcap API-compatible Mode* if prompted). `config.py` also checks `C:\Program Files\Wireshark\tshark.exe` automatically.
  - **Linux / macOS:** Grant non-root packet capture permissions to `tshark` (or run `tshark_service.py` with the required capture privileges).
- **Google Chrome** (or any Chromium browser supporting unpacked Manifest V3 extensions).
- **[uv](https://www.google.com/search?q=https%3A%2F%2Fdocs.astral.sh%2Fuv%2F)** *(recommended; required for `start_siftwire.ps1`)*, or standard `pip` + `venv`.
- *(Optional)* **Node.js** for extension syntax checks (`node --check`) and Neon CLI config tooling (`package.json`).
- *(Optional)* A managed PostgreSQL database (such as [Neon](https://www.google.com/search?q=https%3A%2F%2Fneon.tech) or [Supabase](https://www.google.com/search?q=https%3A%2F%2Fsupabase.com)) for persistent cloud dashboard storage.

Verify your tooling and find your active network interface name:

```bash
uv --version
tshark --version
tshark -D
```

Note the exact interface name from `tshark -D` (for example, `Wi-Fi`, `Ethernet`, `eth0`, or `en0`).

---

## 2. Clone & Install Dependencies

### Option A — Using `uv` *(recommended)*

`uv` reads `pyproject.toml`, `uv.lock`, and `.python-version`, creates `.venv/`, and installs the exact locked environment:

```bash
git clone <your-repo-url> SiftWire
cd SiftWire
uv sync
```

### Option B — Using `pip` + `venv`

**Windows (PowerShell):**

```powershell
git clone <your-repo-url> SiftWire
cd SiftWire
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**

```bash
git clone <your-repo-url> SiftWire
cd SiftWire
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

If you also plan to run the Flask dashboard locally, install its extra dependencies (`gunicorn`, `psycopg[binary]`):

```bash
pip install -r dashboard/requirements.txt
```

---

## 3. Configure `.env`

Copy `.env.example` to `.env`:

**Windows (PowerShell):**

```powershell
Copy-Item .env.example .env
```

**Linux / macOS:**

```bash
cp .env.example .env
```

Review and update the key settings in `.env`:

```env
# Local AI Pipeline API
SAFEBROWSE_API_HOST=127.0.0.1
SAFEBROWSE_API_PORT=5001
# Optional token required in X-API-Token header for POST /clear and POST /block_manual
SAFEBROWSE_API_TOKEN=

# Pipeline timing & unit scaling
SAFEBROWSE_POLL_INTERVAL=6
SAFEBROWSE_NFSTREAM_TIMEOUT=180
SAFEBROWSE_RELOAD_INTERVAL=60
SAFEBROWSE_RETRAIN_INTERVAL=120
# Set to true only if your active model was trained on CICIDS2017 microsecond units
SAFEBROWSE_SCALE_MS_TO_US=false

# Tshark Capture Service
TSHARK_HOST=127.0.0.1
TSHARK_PORT=5000
TSHARK_PATH=
TSHARK_IFACE=Wi-Fi
TSHARK_CAPTURE_DURATION=60

# Optional Cloud Forwarding Bridge
BRIDGE_LOCAL_API_BASE=http://127.0.0.1:5001
BRIDGE_WEBSITE_BASE_URL=http://127.0.0.1:8080
BRIDGE_CHECK_INTERVAL=2
BRIDGE_SOURCE_LABEL=siftwire_bridge
BRIDGE_API_KEY=

# Optional Self-Hosted Dashboard (dashboard/app.py)
DATABASE_URL=
DASHBOARD_DB_PATH=
DASHBOARD_API_KEY=
PORT=8080
```

> **Notes:**
> - Active `.env` variable names keep the `SAFEBROWSE_*` prefix for backward compatibility.
> - Set `BRIDGE_WEBSITE_BASE_URL` with **no trailing slash** (e.g., `https://your-dashboard.example.com`).
> - When `DASHBOARD_API_KEY` is set, `BRIDGE_API_KEY` must match it identically.
> - Never commit `.env` or `.env.*` (only `.env.example` belongs in Git).

---

## 4. Train or Bootstrap the XGBoost Model

The active model binary (`models/active/model_nfstream_features.json`) is gitignored. `ai_whole_pipeline.py` will raise `FileNotFoundError` at startup until a model exists locally.

### Option A — Real CICIDS2017 Dataset *(recommended)*

Place your CICIDS2017 CSV files in `./CICIDS2017` (ignored by `.gitignore`), then run:

```bash
uv run python model_training/retrain_model.py --data-dir ./CICIDS2017 --max-per-class 200000
```

*(Without `uv`, omit `uv run` and use your activated `.venv` Python.)*

The script aligns data to the 31 NFStream features, balances Benign/Attack classes, writes a versioned model and metrics report under `models/versions/`, and evaluates the **promotion gate** (`_should_promote_model()`):
- Compares **Attack F1** (primary) and **accuracy** (tie-breaker) against `models/active/model_nfstream_features.metrics.json`.
- Blocks synthetic `--bootstrap` models from overwriting a real model.
- Updates `models/active/` only when the candidate meets or beats the active model.

Use `--force-promote` to explicitly bypass the promotion gate when replacing an active model.

### Option B — Quick Synthetic Bootstrap *(smoke testing only)*

If you do not have CICIDS2017 downloaded yet and want to verify the pipeline end-to-end:

```bash
uv run python model_training/retrain_model.py --bootstrap
```

### Inspect Model Versions

```bash
uv run python list_model_versions.py
```

---

## 5. Start the Local Services

### One-Command Launch (Windows PowerShell + `uv`)

```powershell
# Start Tshark capture (:5000), AI pipeline (:5001), and cloud bridge
.\start_siftwire.ps1

# Local only (skip bridge_sender.py)
.\start_siftwire.ps1 -NoBridge
```

### Manual Launch (Windows / Linux / macOS)

Open separate terminals (use `uv run python` or your activated `.venv` Python):

1. **Terminal 1 — Tshark packet capture (`http://127.0.0.1:5000`):**
   ```bash
   python tshark_service.py
   ```
2. **Terminal 2 — NFStream + XGBoost API (`http://127.0.0.1:5001`):**
   ```bash
   python ai_whole_pipeline.py
   ```
3. **Terminal 3 — Optional dashboard forwarding bridge:**
   ```bash
   python bridge_sender.py
   ```
4. **Terminal 4 — Optional local dashboard (`http://127.0.0.1:8080`):**
   ```bash
   python dashboard/app.py
   ```

Expected startup logs from `ai_whole_pipeline.py`:
- XGBoost model loads **once** in the main process (31 features).
- Existing records load from `alerts.csv` and `safe.csv` (if present).
- Flask listens on `http://127.0.0.1:5001`, followed by `ModelReloader` (`60`s), `Scheduler` (`120`s), and `watcher_loop()` (`6`s).

---

## 6. Load the Chrome Extension (Manifest V3)

1. Open `chrome://extensions/` in Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select the `final_tskark_extension/` directory inside your `SiftWire` folder.
5. Pin **SiftWire** to the toolbar to access the **Protection Active / Disabled** toggle and **Start Capture / Stop Capture** controls.

If you modify any file in `final_tskark_extension/`, click the reload icon on the extension card in `chrome://extensions/`.

> **Toggle behavior:** Turning protection **off** removes both external threat-feed/ad/redirector rules (`1–5000`) and local AI-flagged rules (`>= 10000`). Turning it **on** restores both sets.

---

## 7. Run or Deploy the Cloud Dashboard

The dashboard in `dashboard/app.py` supports both local SQLite (`dashboard/siftwire.db`) and PostgreSQL (`DATABASE_URL` via `psycopg[binary]`).

### Run Locally (SQLite Fallback)

**Windows (PowerShell):**

```powershell
$env:DASHBOARD_API_KEY = "dev-local-key"
python dashboard/app.py
```

**Linux / macOS:**

```bash
DASHBOARD_API_KEY="dev-local-key" python dashboard/app.py
```

Open `http://127.0.0.1:8080`. The `events` table and indexes (`idx_events_domain`, `idx_events_risk`) are created automatically on startup.

### Deploy to Render (`render.yaml`)

1. Create a PostgreSQL database on [Neon](https://www.google.com/search?q=https%3A%2F%2Fneon.tech) or [Supabase](https://www.google.com/search?q=https%3A%2F%2Fsupabase.com) and copy its connection string (`DATABASE_URL`).
2. Generate a random secret key:
   ```bash
   python -c "import secrets; print(secrets.token_hex(16))"
   ```
3. Deploy `dashboard/` as the root directory using `render.yaml`:
   - **Build command:** `pip install -r requirements.txt`
   - **Start command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2`
   - **Health check path:** `/health`
   - **Python version:** `3.11.9`
4. Set environment variables on your host:
   - `DATABASE_URL` — PostgreSQL connection string
   - `DASHBOARD_API_KEY` — auto-generated by `render.yaml` or set to your secret key
5. Set the **matching** value in your local `.env` as `BRIDGE_API_KEY`, set `BRIDGE_WEBSITE_BASE_URL` to your deployed `https://...` URL, and run `bridge_sender.py`.

---

## 8. Verify End-to-End

### Health & Status Checks

**Linux / macOS / Git Bash:**

```bash
curl http://127.0.0.1:5000/status
curl http://127.0.0.1:5001/status
curl http://127.0.0.1:8080/health
```

**Windows (PowerShell):**

> PowerShell aliases `curl` to `Invoke-WebRequest`, so use `Invoke-RestMethod` (or `curl.exe`).

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5000/status"
Invoke-RestMethod -Uri "http://127.0.0.1:5001/status"
Invoke-RestMethod -Uri "http://127.0.0.1:8080/health"
```

### Trigger a Manual Test Block

**Linux / macOS / Git Bash:**

```bash
curl -X POST http://127.0.0.1:5001/block_manual \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com"}'
```

**Windows (PowerShell):**

```powershell
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:5001/block_manual" `
  -ContentType "application/json" `
  -Body '{"domain":"example.com"}'
```

*(Include `-H "X-API-Token: <token>"` if `SAFEBROWSE_API_TOKEN` is configured.)*

### Verify Forwarding & Probability Scores

```bash
curl http://127.0.0.1:5001/alerts
curl http://127.0.0.1:5001/safe_urls
```

`/alerts`, `/safe_urls`, and `/safe_flows` include `"scores": {...}` containing per-domain `predict_proba` values alongside the domain lists. If `bridge_sender.py` is running, both unsafe and safe domains appear on the dashboard (`High` ≥ `0.7`, `Medium` ≥ `0.4`, `Low` < `0.4`; manual/missing scores fall back to `0.99` / `0.0`).

### Clear Test State

```bash
curl -X POST http://127.0.0.1:5001/clear
```

---

## 9. Run Automated Tests & Syntax Checks

```bash
# Unit test suite (10/10 passing in latest local run)
python -m unittest discover -s tests -v

# Chrome extension service-worker syntax check
node --check final_tskark_extension/background.js
```

What the unit test suite verifies:
- Portable `config.py` defaults and `.env` loader parsing
- `py_compile` checks across all core Python modules
- Valid Manifest V3 `manifest.json` and required permissions
- 31-feature alignment with `models/active/model_nfstream_features.metrics.json`
- Live `normalize_observable()` import from `ai_whole_pipeline.py` (with stdlib fallback)
- `--bootstrap` and `--force-promote` CLI flags
- `test_model_promotion_gating` (Attack F1/accuracy & synthetic-over-real protection)
- `test_nfstream_timeout_and_bridge_risk_levels`
- `test_ieee_paper_removed_from_package`

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `Invoke-WebRequest : Cannot bind parameter 'Headers'` | PowerShell aliases `curl` to `Invoke-WebRequest` | Use `Invoke-RestMethod` or `curl.exe` |
| `No such device` / empty `.pcap` captures | Wrong `TSHARK_IFACE`, missing Npcap, or insufficient capture permissions | Run `tshark -D` and update `TSHARK_IFACE` in `.env` |
| `FileNotFoundError` for model on startup | `models/active/model_nfstream_features.json` is gitignored | Run `model_training/retrain_model.py --data-dir ./CICIDS2017` (or `--bootstrap`) |
| `nfstream-timeout: <pcap>` in `logs/last_nfstream.log` | `NFStreamer.to_pandas()` exceeded `SAFEBROWSE_NFSTREAM_TIMEOUT` | Increase `SAFEBROWSE_NFSTREAM_TIMEOUT` or reduce `TSHARK_CAPTURE_DURATION` |
| New retrained model not promoted to `models/active/` | Candidate did not beat active Attack F1 / accuracy, or `--bootstrap` tried to overwrite a real model | Inspect `promotion_reason` in `models/versions/*.metrics.json`; pass `--force-promote` only if intended |
| `401 Unauthorized` from dashboard ingestion | `BRIDGE_API_KEY` does not match `DASHBOARD_API_KEY` | Set the exact same value in both places and restart `bridge_sender.py` |
| `401 {"error": "unauthorized"}` on `/clear` or `/block_manual` | `SAFEBROWSE_API_TOKEN` is set | Send matching `X-API-Token` header |
| Cold-start timeout when posting to cloud host | Free-tier host was sleeping | `bridge_sender.py` uses a `30s` timeout; wait for the wake-up poll to succeed |

---

## 11. Git Hygiene Checklist

Confirm these runtime/local artifacts stay **untracked** before committing:

- `.env` and `.env.*` (keep only `.env.example`)
- `parent/` (live domain-to-IP JSON files)
- `flow_captures/`, `cicflow_output/`, `training_data/`, `logs/`
- `safe.csv`, `alerts.csv`, `nfstream_test_output.csv`, `test_dummy*.csv`
- `*.db` (including `dashboard/siftwire.db` and any legacy SQLite files)
- `final_tskark_extension/_metadata/`
- `models/versions/` and `models/active/*.json`

If any were accidentally tracked, untrack them without deleting local files:

```bash
git rm --cached -r parent/ models/versions/ final_tskark_extension/_metadata/
git rm --cached safe.csv alerts.csv dashboard/siftwire.db
```

If `.env` was ever pushed to a remote repository, **rotate your database password and API keys immediately**.
