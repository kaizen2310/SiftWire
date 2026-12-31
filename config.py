"""Centralized environment-based configuration for SafeBrowse.

Loads optional key=value pairs from a local .env file without requiring
third-party dependencies, then exposes portable defaults relative to the
repository root.
"""

import os
import shutil

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))


def _load_dotenv(env_path):
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


_load_dotenv(os.path.join(PROJECT_ROOT, ".env"))


def _get_str(name, default=""):
    val = os.environ.get(name, "").strip()
    return val if val else default


def _get_int(name, default):
    val = os.environ.get(name, "").strip()
    try:
        return int(val) if val else default
    except ValueError:
        return default


def _get_bool(name, default=False):
    val = os.environ.get(name, "").strip().lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    return default


def _detect_tshark():
    configured = _get_str("TSHARK_PATH", "")
    if configured:
        return configured
    found = shutil.which("tshark")
    if found:
        return found
    win_default = r"C:\Program Files\Wireshark\tshark.exe"
    if os.path.exists(win_default):
        return win_default
    return "tshark"


# Directories & Files
BASE_DIR = _get_str("SAFEBROWSE_BASE_DIR", PROJECT_ROOT)
FLOW_CAPTURE_DIR = os.path.join(BASE_DIR, "flow_captures")
PROCESSED_DIR = os.path.join(FLOW_CAPTURE_DIR, "processed")
CSV_OUTPUT_DIR = os.path.join(BASE_DIR, "cicflow_output")
LOG_DIR = os.path.join(BASE_DIR, "logs")
PARENT_DIR = os.path.join(BASE_DIR, "parent")
ALERTS_CSV = os.path.join(BASE_DIR, "alerts.csv")
SAFE_CSV = os.path.join(BASE_DIR, "safe.csv")
TRAINING_DATA_DIR = os.path.join(BASE_DIR, "training_data")
STAGING_DIR = os.path.join(TRAINING_DATA_DIR, "staging")

# Model Training & Active Model
MODEL_TRAINING_DIR = _get_str(
    "SAFEBROWSE_MODEL_TRAINING_DIR",
    os.path.join(PROJECT_ROOT, "model_training"),
)
MODELS_DIR = _get_str("SAFEBROWSE_MODELS_DIR", os.path.join(BASE_DIR, "models"))
ACTIVE_MODEL_DIR = os.path.join(MODELS_DIR, "active")
VERSIONED_MODELS_DIR = os.path.join(MODELS_DIR, "versions")
MODEL_PATH = _get_str(
    "SAFEBROWSE_MODEL_PATH",
    os.path.join(ACTIVE_MODEL_DIR, "model_nfstream_features.json"),
)
ACTIVE_METADATA_PATH = os.path.join(
    ACTIVE_MODEL_DIR, "model_nfstream_features.metrics.json"
)
RETRAIN_SCRIPT_PATH = os.path.join(MODEL_TRAINING_DIR, "retrain_model.py")

# AI Pipeline API
API_HOST = _get_str("SAFEBROWSE_API_HOST", "127.0.0.1")
API_PORT = _get_int("SAFEBROWSE_API_PORT", 5001)
ALLOWED_ORIGINS = [
    o.strip() for o in _get_str("SAFEBROWSE_ALLOWED_ORIGINS", "*").split(",") if o.strip()
]
API_TOKEN = _get_str("SAFEBROWSE_API_TOKEN", "")

# Pipeline Timing & Flags
POLL_INTERVAL = _get_int("SAFEBROWSE_POLL_INTERVAL", 6)
NFSTREAM_TIMEOUT = _get_int("SAFEBROWSE_NFSTREAM_TIMEOUT", 180)
RELOAD_INTERVAL = _get_int("SAFEBROWSE_RELOAD_INTERVAL", 60)
RETRAIN_INTERVAL = _get_int("SAFEBROWSE_RETRAIN_INTERVAL", 120)
KEEP_ISOLATED_DIR = _get_bool("SAFEBROWSE_KEEP_ISOLATED_DIR", False)
SAVE_NFSTREAM_LOGS = _get_bool("SAFEBROWSE_SAVE_NFSTREAM_LOGS", True)
SCALE_MS_TO_US = _get_bool("SAFEBROWSE_SCALE_MS_TO_US", False)

# Tshark Capture Service
TSHARK_HOST = _get_str("TSHARK_HOST", "127.0.0.1")
TSHARK_PORT = _get_int("TSHARK_PORT", 5000)
TSHARK_EXE = _detect_tshark()
TSHARK_IFACE = _get_str("TSHARK_IFACE", "Wi-Fi")
TSHARK_CAPTURE_DURATION = _get_int("TSHARK_CAPTURE_DURATION", 60)

# Optional Cloud Forwarding Bridge
BRIDGE_LOCAL_API_BASE = _get_str("BRIDGE_LOCAL_API_BASE", f"http://{API_HOST}:{API_PORT}")
BRIDGE_WEBSITE_BASE_URL = _get_str(
    "BRIDGE_WEBSITE_BASE_URL", "https://webguard-ofao.onrender.com"
)
BRIDGE_CHECK_INTERVAL = _get_int("BRIDGE_CHECK_INTERVAL", 2)
BRIDGE_SOURCE_LABEL = _get_str("BRIDGE_SOURCE_LABEL", "safebrowse_bridge")
