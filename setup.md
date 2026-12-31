# SiftWire Setup Guide

End-to-end guide for running **SiftWire** locally on Windows (with `uv`), loading the Manifest V3 Chrome extension, deploying the cloud dashboard with optional PostgreSQL, and verifying the full pipeline.

---

## 1. Prerequisites

- **Windows 10/11** (for live packet capture via Tshark + Npcap)
- **Python 3.10 or 3.11** (managed automatically by `uv`)
- **[`uv`](https://docs.astral.sh/uv/)** installed and available on `PATH`
- **Wireshark / Tshark** installed with **Npcap** (choose *Install Npcap in WinPcap API-compatible Mode* if prompted)
- **Google Chrome** (or any Chromium browser supporting Manifest V3 unpacked extensions)
- *(Optional)* **Git**, plus a free PostgreSQL database (such as [Neon](https://www.google.com/search?q=https%3A%2F%2Fneon.tech%2F) or [Supabase](https://www.google.com/search?q=https%3A%2F%2Fsupabase.com%2F)) and a hosting provider for the dashboard

Verify Tshark and `uv` in PowerShell:

```powershell
uv --version
tshark --version
tshark -D
```

Note the exact interface name from `tshark -D` (for example, `Wi-Fi` or `Ethernet`).

---

## 2. Clone & Install Dependencies (`uv`)

`uv` reads `pyproject.toml` and `.python-version`, creates `.venv/` automatically, and runs commands inside it—you don't need to create or activate a virtual environment manually.

```powershell
git clone <your-repo-url> SiftWire
cd SiftWire
uv sync
```

---

## 3. Configure `.env`

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

Key values to review in `.env`:

```env
# Local pipeline API
SAFEBROWSE_API_HOST=127.0.0.1
SAFEBROWSE_API_PORT=5001

# Packet capture service
TSHARK_HOST=127.0.0.1
TSHARK_PORT=5000
TSHARK_IFACE=Wi-Fi
TSHARK_CAPTURE_DURATION=60

# Optional dashboard forwarding bridge
BRIDGE_LOCAL_API_BASE=http://127.0.0.1:5001
BRIDGE_WEBSITE_BASE_URL=http://127.0.0.1:8080
BRIDGE_CHECK_INTERVAL=2
BRIDGE_SOURCE_LABEL=siftwire_bridge
BRIDGE_API_KEY=<matching-dashboard-api-key>
```

> **Note:** Active `.env` variable names keep the `SAFEBROWSE_*` prefix for backward compatibility with existing local environments. Never commit `.env` or `.env.*` (only `.env.example` belongs in Git).

If you only run the dashboard locally, leave `BRIDGE_WEBSITE_BASE_URL=http://127.0.0.1:8080`. When pointing at a hosted dashboard, set it to your `https://...` URL with **no trailing slash**.

---

## 4. Train or Bootstrap the XGBoost Model

The active model artifact (`models/active/model_nfstream_features.json`) is intentionally untracked in Git. Generate it locally before starting the pipeline.

### Option A — Real CICIDS2017 Dataset *(recommended)*

Place your CICIDS2017 CSV files inside `./CICIDS2017` (ignored by `.gitignore`), then run:

```powershell
uv run python model_training/retrain_model.py --data-dir ./CICIDS2017
```

The training script automatically removes duplicate CSV columns, aligns to the 31 NFStream features, saves a versioned backup under `models/versions/`, and promotes the new model to `models/active/`.

### Option B — Quick Synthetic Bootstrap *(testing only)*

If you don't have CICIDS2017 downloaded yet and just want to verify the pipeline end-to-end:

```powershell
uv run python model_training/retrain_model.py --bootstrap
```

Check saved model versions at any time:

```powershell
uv run python list_model_versions.py
```

---

## 5. Run the Local Pipeline

### One-Command Launch *(recommended)*

Use `start_siftwire.ps1` from the project root:

```powershell
# Pipeline + Tshark capture + forwarding bridge
.\start_siftwire.ps1

# Local only (skip bridge_sender.py)
.\start_siftwire.ps1 -NoBridge
```

### Manual Launch (Separate PowerShell Windows)

If you prefer watching each service log individually:

1. **Terminal 1 — Tshark packet capture (`http://127.0.0.1:5000`):**
   ```powershell
   uv run python tshark_service.py
   ```
2. **Terminal 2 — NFStream + XGBoost API (`http://127.0.0.1:5001`):**
   ```powershell
   uv run python ai_whole_pipeline.py
   ```
3. **Terminal 3 — Optional dashboard bridge:**
   ```powershell
   uv run python bridge_sender.py
   ```

Expected startup logs from `ai_whole_pipeline.py`:
- XGBoost model loads **once** at startup (31 features).
- Previous blocked/safe state is restored from disk.
- Flask listens on `http://127.0.0.1:5001`.

---

## 6. Load the Chrome Extension (Manifest V3)

1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select the `final_tskark_extension/` folder inside your `SiftWire` directory.
5. Pin **SiftWire** to the toolbar to view live status, blocked count, and quick controls.

If you edit any file in `final_tskark_extension/`, click the reload icon on the extension card in `chrome://extensions`.

---

## 7. Run or Deploy the Dashboard

The dashboard lives in `dashboard/` and supports **both** local SQLite (`siftwire.db`) and external PostgreSQL (`DATABASE_URL` via `psycopg`).

### Run Dashboard Locally

```powershell
cd dashboard
uv run pip install -r requirements.txt
$env:DASHBOARD_API_KEY = "dev-local-key"
uv run python app.py
```

Open `http://127.0.0.1:8080` in your browser. Without `DATABASE_URL`, it stores events in `dashboard/siftwire.db`.

### Deploy to the Cloud

1. Create a free PostgreSQL database on [Neon](https://www.google.com/search?q=https%3A%2F%2Fneon.tech%2F) or [Supabase](https://www.google.com/search?q=https%3A%2F%2Fsupabase.com%2F) and copy its connection string (`DATABASE_URL`).
2. Generate a random secret key for ingestion authentication (for example, `python -c "import secrets; print(secrets.token_hex(16))"`).
3. Deploy `dashboard/` as the root directory using `dashboard/requirements.txt` and start command:
   ```text
   gunicorn app:app --bind 0.0.0.0:$PORT --workers 2
   ```
   *(If deploying on a platform that reads `render.yaml`, those values are already configured under `siftwire-dashboard` with health check `/health`.)*
4. Set these environment variables on your host:
   - `DATABASE_URL` — your PostgreSQL connection string
   - `DASHBOARD_API_KEY` — the secret key you generated
5. Set the **same** key locally in `.env` as `BRIDGE_API_KEY`, set `BRIDGE_WEBSITE_BASE_URL` to your deployed `https://...` URL, and run `bridge_sender.py`.

---

## 8. Verify End-to-End (PowerShell)

> **Windows PowerShell tip:** `curl` is an alias for `Invoke-WebRequest`, so use `Invoke-RestMethod` (or `curl.exe`) for JSON requests.

### Check the Local Pipeline API

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5001/alerts"
Invoke-RestMethod -Uri "http://127.0.0.1:5001/safe_urls"
```

### Trigger a Manual Test Block

```powershell
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:5001/block_manual" `
  -ContentType "application/json" `
  -Body '{"domain":"example.com"}'
```

Expected response:

```text
blocked_ips_count blocked_parents_count message
----------------- --------------------- -------
                0                     3 Blocked Domain: example.com
```

If `bridge_sender.py` is running, `example.com` will appear on your SiftWire dashboard with source `siftwire_bridge`.

### Check the Dashboard Health Endpoint

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8080/health"
```

*(Replace `http://127.0.0.1:8080` with your live `https://...` URL when deployed.)*

---

## 9. Run Tests

```powershell
uv run python -m unittest discover -s tests -v
```

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Invoke-WebRequest : Cannot bind parameter 'Headers'` | PowerShell aliases `curl` to `Invoke-WebRequest` | Use `Invoke-RestMethod` or `curl.exe` |
| `No such device` / empty `.pcap` captures | Wrong `TSHARK_IFACE` or missing Npcap | Check `tshark -D` and update `TSHARK_IFACE` in `.env` |
| `401 Unauthorized` from dashboard ingestion | `BRIDGE_API_KEY` does not match `DASHBOARD_API_KEY` | Set the exact same value in both places and restart `bridge_sender.py` |
| Cold-start timeout when posting to cloud host | Free-tier host was sleeping | `bridge_sender.py` uses a `30s` timeout; wait for the first wake-up poll to complete |
| Model file missing on startup | `models/active/model_nfstream_features.json` is untracked | Run `model_training/retrain_model.py --data-dir ./CICIDS2017` (or `--bootstrap`) |
| `test_config_defaults_are_portable` fails locally | Test checks `config.BASE_DIR` for a local folder username | Update the test to scan `config.py`'s source text instead of `config.BASE_DIR` |

---

## 11. Git Hygiene Checklist

Confirm these stay **untracked** before pushing:

- `.env` and `.env.*` (keep only `.env.example`)
- `parent/` (live domain-to-IP JSON files)
- `safe.csv`, `alerts.csv`, `nfstream_test_output.csv`, `test_dummy*.csv`
- `*.db` (including any legacy `dashboard/safebrowse.db`)
- `final_tskark_extension/_metadata/`
- `models/versions/` and `models/active/*.json`

If any were committed earlier, untrack them without deleting local copies:

```powershell
git rm --cached -r parent/ models/versions/ final_tskark_extension/_metadata/
git rm --cached safe.csv alerts.csv nfstream_test_output.csv test_dummy.csv test_dummy.labeled.csv dashboard/safebrowse.db
```

If `.env` was ever pushed to a remote repository, **rotate your database password and API keys immediately** even after rewriting Git history.
