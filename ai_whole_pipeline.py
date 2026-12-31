"""
Final ai_whole_pipeline.py
- Keeps parent+source mapping (option B)
- Robust CICFlowMeter invocation (wildcard classpath)
- Saves cicflow stdout/stderr logs (logs/)
- Moves pcaps to processed/ only after success
- Flask endpoints for extension compatibility
"""

import os
import sys
import time
import glob
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime
import socket
import json
from urllib.parse import urlparse

import pandas as pd
import numpy as np
import joblib

from flask import Flask, jsonify, request
from flask_cors import CORS

import config

# ================== CONFIG (loaded from config.py / .env) ==================
BASE_DIR = config.BASE_DIR

FLOW_CAPTURE_DIR = config.FLOW_CAPTURE_DIR
PROCESSED_DIR = config.PROCESSED_DIR
CSV_OUTPUT_DIR = config.CSV_OUTPUT_DIR
LOG_DIR = config.LOG_DIR
PARENT_DIR = config.PARENT_DIR
ALERTS_CSV = config.ALERTS_CSV
SAFE_CSV = config.SAFE_CSV
TRAINING_DATA_DIR = config.TRAINING_DATA_DIR
STAGING_DIR = config.STAGING_DIR
MODEL_TRAINING_DIR = config.MODEL_TRAINING_DIR
MODEL_PATH = config.MODEL_PATH

# nfstream configuration
POLL_INTERVAL = config.POLL_INTERVAL
NFSTREAM_TIMEOUT = config.NFSTREAM_TIMEOUT
KEEP_ISOLATED_DIR = config.KEEP_ISOLATED_DIR
SAVE_NFSTREAM_LOGS = config.SAVE_NFSTREAM_LOGS
SCALE_MS_TO_US = config.SCALE_MS_TO_US
# ==============================================================================

# Expected nfstream features (31 features used in Model B)
NFSTREAM_FEATURE_COLUMNS = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Mean", "Fwd Packet Length Max", "Fwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Mean", "Bwd IAT Mean",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "Average Packet Size", "Fwd Avg Bytes/Bulk", "Bwd Avg Bytes/Bulk",
    "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Subflow Bwd Packets", "Subflow Bwd Bytes",
]


# create necessary folders
os.makedirs(FLOW_CAPTURE_DIR, exist_ok=True)
os.makedirs(PROCESSED_DIR, exist_ok=True)
os.makedirs(CSV_OUTPUT_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(PARENT_DIR, exist_ok=True)
os.makedirs(TRAINING_DATA_DIR, exist_ok=True)
os.makedirs(STAGING_DIR, exist_ok=True)

# --- in-memory stores ---
blocked_parents = set()   # parent domains / fallback IPs marked attack
safe_parents = set()      # parent domains / fallback IPs marked safe
blocked_ips = set()       # raw unsafe IPs
safe_ips = set()          # raw safe IPs
blocked_scores = {}       # observable -> max attack probability (0.0..1.0)
safe_scores = {}          # observable -> latest attack probability (0.0..1.0)
last_model_update_time = None # Timestamp of last model reload

alerts_log_lock = threading.Lock()
safe_log_lock = threading.Lock()
parent_lock = threading.Lock()

# === Load ML model (XGBoost) lazily in main process only ===
# Moving model loading into load_initial_model() prevents Windows multiprocessing
# workers spawned by NFStreamer from re-loading XGBoost on module import.
model = None
FEATURE_NAMES = NFSTREAM_FEATURE_COLUMNS

def load_initial_model():
    global model, last_model_update_time
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"Model file not found at: {MODEL_PATH}. "
            "Run `python model_training/retrain_model.py --data-dir ./CICIDS2017` "
            "or `python model_training/retrain_model.py --bootstrap` for smoke testing."
        )

    print("[MODEL] Loading XGBoost model from:", MODEL_PATH)
    try:
        from xgboost import XGBClassifier
        loaded = XGBClassifier()
        loaded.load_model(MODEL_PATH)
        model = loaded
        last_model_update_time = datetime.fromtimestamp(os.path.getmtime(MODEL_PATH)).isoformat()
        print("[MODEL] XGBoost model loaded successfully")
        print("[MODEL] Feature names count:", len(FEATURE_NAMES))
    except Exception as e:
        print(f"[MODEL] Error loading initial model: {e}")
        model = None
        last_model_update_time = "Error"

# ===== Parent mapping storage helpers =====
# Each parent mapping stored as JSON file: PARENT_DIR/<parent>.json  with {"parent":"example.com","sources":["1.2.3.4", ...]}
def parent_file_for(parent):
    safe_name = parent.replace("/", "_").replace("\\", "_").replace(":", "_")
    return os.path.join(PARENT_DIR, f"{safe_name}.json")

def add_parent_mapping(parent, source_ip_or_host):
    if not parent:
        return
    
    # Resolve hostname to IPs if possible to ensure we catch traffic to those IPs
    new_sources = {str(source_ip_or_host)}
    try:
        # socket.gethostbyname_ex returns (hostname, aliaslist, ipaddrlist)
        # This handles cases where a domain resolves to multiple IPs
        _, _, ips = socket.gethostbyname_ex(source_ip_or_host)
        for ip in ips:
            new_sources.add(str(ip))
    except Exception:
        pass

    fn = parent_file_for(parent)
    with parent_lock:
        data = {"parent": parent, "sources": []}
        if os.path.exists(fn):
            try:
                with open(fn, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                data = {"parent": parent, "sources": []}
        
        existing_sources = set(data["sources"])
        updated = False
        for s in new_sources:
            if s not in existing_sources:
                data["sources"].append(s)
                updated = True
        
        if updated:
            with open(fn, "w", encoding="utf-8") as f:
                json.dump(data, f)
    print(f"[PARENT] Saved mapping: {parent} -> {list(new_sources)}")

def load_all_parent_mappings():
    mappings = {}
    with parent_lock:
        for jf in glob.glob(os.path.join(PARENT_DIR, "*.json")):
            try:
                with open(jf, "r", encoding="utf-8") as f:
                    data = json.load(f)
                parent = data.get("parent")
                sources = data.get("sources", [])
                if parent:
                    mappings[parent] = sources
            except Exception:
                pass
    return mappings

def find_parent_for_source(source):
    """Return parent domain if any mapping contains this source (exact match)."""
    mappings = load_all_parent_mappings()
    for parent, sources in mappings.items():
        for s in sources:
            if str(s).strip() == str(source).strip():
                return parent
    return None

# ===== nfstream processing helper =====
LAST_NFSTREAM_LOG = os.path.join(LOG_DIR, "last_nfstream.log")


def _run_with_timeout(fn, timeout):
    """Run fn() in a worker thread and raise TimeoutError if it exceeds timeout seconds."""
    if not timeout or timeout <= 0:
        return fn()
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(fn)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeoutError as exc:
        future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        raise TimeoutError(f"Operation timed out after {timeout}s") from exc
    finally:
        executor.shutdown(wait=False)


def run_nfstream(input_dir, output_dir, timeout=NFSTREAM_TIMEOUT):
    """
    Run nfstream on the input directory using NFStreamer.
    Processes all .pcap files in input_dir and outputs CSV to output_dir.
    Extracts 31 features that match our trained model.
    """
    try:
        from nfstream import NFStreamer
        import pandas as pd
    except ImportError as ie:
        print("[nfstream] nfstream not installed. Run: pip install nfstream")
        return False, f"nfstream-import-error: {ie}"
    
    # Find pcap files in input directory
    pcap_files = glob.glob(os.path.join(input_dir, "*.pcap"))
    if not pcap_files:
        print("[nfstream] No .pcap files found in", input_dir)
        return False, "no-pcap-files"
    
    log_messages = []
    all_flows = []
    
    for pcap_file in pcap_files:
        pcap_base = os.path.basename(pcap_file)
        print(f"[nfstream] Processing {pcap_base}...")
        log_messages.append(f"Processing {pcap_base}")
        
        try:
            # Create NFStreamer and extract flows with timeout enforcement
            def _extract():
                streamer = NFStreamer(source=pcap_file, statistical_analysis=True)
                return streamer.to_pandas()

            flows_df = _run_with_timeout(_extract, timeout)

            if flows_df.empty:
                log_messages.append(f"  WARNING: No flows extracted from {pcap_base}")
                continue

            log_messages.append(f"  Extracted {len(flows_df)} flows")
            all_flows.append(flows_df)

        except TimeoutError as te:
            msg = f"  TIMEOUT processing {pcap_base}: {te}"
            log_messages.append(msg)
            print(f"[nfstream] Timeout processing {pcap_base}: {te}")
            if SAVE_NFSTREAM_LOGS:
                try:
                    with open(LAST_NFSTREAM_LOG, "w", encoding="utf-8") as f:
                        f.write("\n".join(log_messages))
                except Exception:
                    pass
            return False, f"nfstream-timeout: {pcap_base}"
        except Exception as e:
            log_messages.append(f"  ERROR processing {pcap_base}: {e}")
            print(f"[nfstream] Error processing {pcap_base}: {e}")
            continue
    
    if not all_flows:
        log_msg = "\n".join(log_messages)
        if SAVE_NFSTREAM_LOGS:
            try:
                with open(LAST_NFSTREAM_LOG, "w", encoding="utf-8") as f:
                    f.write(log_msg)
            except:
                pass
        return False, "no-flows-extracted"
    
    # Combine all flows
    combined_flows = pd.concat(all_flows, ignore_index=True)
    log_messages.append(f"Total flows: {len(combined_flows)}")
    
    # Map nfstream columns to CICFlowMeter-style column names
    # nfstream uses different column names, we need to create the mapping
    mapped_df = pd.DataFrame()
    
    try:
        # Basic mappings from nfstream to our expected column names
        time_scale = 1000.0 if SCALE_MS_TO_US else 1.0
        mapped_df['Flow Duration'] = combined_flows['bidirectional_duration_ms'] * time_scale
        mapped_df['Total Fwd Packets'] = combined_flows['src2dst_packets']
        mapped_df['Total Backward Packets'] = combined_flows['dst2src_packets']
        mapped_df['Total Length of Fwd Packets'] = combined_flows['src2dst_bytes']
        mapped_df['Total Length of Bwd Packets'] = combined_flows['dst2src_bytes']
        
        # Packet length statistics
        mapped_df['Fwd Packet Length Mean'] = combined_flows['src2dst_mean_ps']
        mapped_df['Fwd Packet Length Max'] = combined_flows['src2dst_max_ps']
        mapped_df['Fwd Packet Length Min'] = combined_flows['src2dst_min_ps']
        mapped_df['Bwd Packet Length Mean'] = combined_flows['dst2src_mean_ps']
        mapped_df['Bwd Packet Length Max'] = combined_flows['dst2src_max_ps']
        mapped_df['Bwd Packet Length Min'] = combined_flows['dst2src_min_ps']
        
        # Flow rates (calculate from totals and duration)
        duration_sec = combined_flows['bidirectional_duration_ms'] / 1000.0
        duration_sec = duration_sec.replace(0, 0.001)  # Avoid division by zero
        mapped_df['Flow Bytes/s'] = (combined_flows['src2dst_bytes'] + combined_flows['dst2src_bytes']) / duration_sec
        mapped_df['Flow Packets/s'] = (combined_flows['src2dst_packets'] + combined_flows['dst2src_packets']) / duration_sec
        
        # Inter-arrival times
        mapped_df['Flow IAT Mean'] = combined_flows['bidirectional_mean_piat_ms'] * time_scale
        mapped_df['Flow IAT Max'] = combined_flows['bidirectional_max_piat_ms'] * time_scale
        mapped_df['Flow IAT Min'] = combined_flows['bidirectional_min_piat_ms'] * time_scale
        mapped_df['Fwd IAT Mean'] = combined_flows['src2dst_mean_piat_ms'] * time_scale
        mapped_df['Bwd IAT Mean'] = combined_flows['dst2src_mean_piat_ms'] * time_scale
        
        # TCP flags
        mapped_df['FIN Flag Count'] = combined_flows['bidirectional_fin_packets']
        mapped_df['SYN Flag Count'] = combined_flows['bidirectional_syn_packets']
        mapped_df['RST Flag Count'] = combined_flows['bidirectional_rst_packets']
        mapped_df['PSH Flag Count'] = combined_flows['bidirectional_psh_packets']
        mapped_df['ACK Flag Count'] = combined_flows['bidirectional_ack_packets']
        mapped_df['URG Flag Count'] = combined_flows['bidirectional_urg_packets']
        
        # Additional metrics (calculate approximations)
        total_packets = combined_flows['src2dst_packets'] + combined_flows['dst2src_packets']
        total_bytes = combined_flows['src2dst_bytes'] + combined_flows['dst2src_bytes']
        mapped_df['Average Packet Size'] = total_bytes / total_packets.replace(0, 1)
        
        # Bulk/Subflow features (use raw values or calculate)
        mapped_df['Fwd Avg Bytes/Bulk'] = combined_flows['src2dst_bytes'] / combined_flows['src2dst_packets'].replace(0, 1)
        mapped_df['Bwd Avg Bytes/Bulk'] = combined_flows['dst2src_bytes'] / combined_flows['dst2src_packets'].replace(0, 1)
        
        # Subflow metrics (same as forward/backward for simplicity)
        mapped_df['Subflow Fwd Packets'] = combined_flows['src2dst_packets']
        mapped_df['Subflow Fwd Bytes'] = combined_flows['src2dst_bytes']
        mapped_df['Subflow Bwd Packets'] = combined_flows['dst2src_packets']
        mapped_df['Subflow Bwd Bytes'] = combined_flows['dst2src_bytes']
        
        # Add source and destination for tracking
        mapped_df['src_ip'] = combined_flows['src_ip']
        mapped_df['dst_ip'] = combined_flows['dst_ip']
        mapped_df['src_port'] = combined_flows['src_port']
        mapped_df['dst_port'] = combined_flows['dst_port']
        
    except KeyError as ke:
        log_messages.append(f"ERROR: Column mapping failed - {ke}")
        log_msg = "\n".join(log_messages)
        if SAVE_NFSTREAM_LOGS:
            try:
                with open(LAST_NFSTREAM_LOG, "w", encoding="utf-8") as f:
                    f.write(log_msg)
            except:
                pass
        return False, f"column-mapping-error: {ke}"
    
    # Save to CSV
    output_csv = os.path.join(output_dir, "merged_output.csv")
    try:
        mapped_df.to_csv(output_csv, index=False)
        log_messages.append(f"Saved to {output_csv}")
        print(f"[nfstream] Saved {len(mapped_df)} flows to {output_csv}")
    except Exception as e:
        log_messages.append(f"ERROR saving CSV: {e}")
        log_msg = "\n".join(log_messages)
        if SAVE_NFSTREAM_LOGS:
            try:
                with open(LAST_NFSTREAM_LOG, "w", encoding="utf-8") as f:
                    f.write(log_msg)
            except:
                pass
        return False, f"csv-save-error: {e}"
    
    log_msg = "\n".join(log_messages)
    if SAVE_NFSTREAM_LOGS:
        try:
            with open(LAST_NFSTREAM_LOG, "w", encoding="utf-8") as f:
                f.write(log_msg)
        except:
            pass
    
    print("[nfstream] Completed successfully.")
    return True, log_msg

# ===== URL/IP normalization helpers =====
def ip_to_hostname(ip):
    # User requested NO reverse DNS (ugly names like ec2-...)
    # We only want Parent Domain (from mapping) or Raw IP.
    return None
    # try:
    #     hostname, _, _ = socket.gethostbyaddr(str(ip))
    #     return hostname
    # except Exception:
    #     return None

def find_url_column(df):
    for c in df.columns:
        lc = c.lower()
        if "host" in lc or "http" in lc or "uri" in lc or "url" in lc or "domain" in lc:
            return c
    return None

def normalize_url_from_row(df_row, url_col, dst_ip_col):
    # prefer explicit url/host
    if url_col:
        val = df_row.get(url_col)
        if pd.notna(val) and str(val).strip() != "":
            return str(val).strip()
    # fallback to dst ip
    if dst_ip_col and dst_ip_col in df_row:
        ipval = df_row.get(dst_ip_col)
        if pd.notna(ipval) and str(ipval).strip() != "":
            host = ip_to_hostname(str(ipval).strip())
            if host:
                return host
            else:
                return str(ipval).strip()
    return "unknown"

# ===== Append logs =====
def append_alert(parent_or_source, pcap_name, csvname, flow_idx, confidence=None):
    parent_or_source = normalize_observable(parent_or_source)
    if not parent_or_source:
        return

    row = {
        "timestamp": datetime.now().isoformat(),
        "parent_or_source": parent_or_source,
        "pcap": os.path.basename(pcap_name),
        "csv": os.path.basename(csvname),
        "flow_index": flow_idx,
        "prediction": "Attack"
    }
    with alerts_log_lock:
        header = not os.path.exists(ALERTS_CSV)
        pd.DataFrame([row]).to_csv(ALERTS_CSV, mode="a", index=False, header=header)
    # update in-memory
    if is_probably_domain(parent_or_source):
        safe_parents.discard(parent_or_source)
        blocked_parents.add(parent_or_source)
    else:
        safe_ips.discard(parent_or_source)
        blocked_ips.add(parent_or_source)
    safe_scores.pop(parent_or_source, None)
    if confidence is not None:
        score = max(0.0, min(1.0, float(confidence)))
        prev = blocked_scores.get(parent_or_source)
        blocked_scores[parent_or_source] = score if prev is None else max(prev, score)
    print(f"[ALERT] Logged Attack: {parent_or_source} (flow {flow_idx})")

def append_safe(parent_or_source, pcap_name, csvname, flow_idx, confidence=None):
    parent_or_source = normalize_observable(parent_or_source)
    if not parent_or_source:
        return

    row = {
        "timestamp": datetime.now().isoformat(),
        "parent_or_source": parent_or_source,
        "pcap": os.path.basename(pcap_name),
        "csv": os.path.basename(csvname),
        "flow_index": flow_idx,
        "prediction": "Benign"
    }
    with safe_log_lock:
        header = not os.path.exists(SAFE_CSV)
        pd.DataFrame([row]).to_csv(SAFE_CSV, mode="a", index=False, header=header)
    is_blocked = parent_or_source in blocked_parents or parent_or_source in blocked_ips
    if is_probably_domain(parent_or_source):
        if parent_or_source not in blocked_parents:
            safe_parents.add(parent_or_source)
    else:
        if parent_or_source not in blocked_ips:
            safe_ips.add(parent_or_source)
    if not is_blocked and confidence is not None:
        safe_scores[parent_or_source] = max(0.0, min(1.0, float(confidence)))

def is_probably_domain(s):
    s = str(s).strip()
    # trivial heuristic: if contains letters and dot, treat as domain
    return bool(s and any(c.isalpha() for c in s) and "." in s)

def normalize_observable(value):
    """Normalize domains/URLs so safe and unsafe sets compare consistently."""
    value = str(value or "").strip()
    if not value:
        return ""

    parsed = urlparse(value if "://" in value else f"//{value}")
    host = parsed.netloc or parsed.path.split("/")[0]
    if host and any(c.isalpha() for c in host):
        return host.lower().removeprefix("www.")

    return value

# ===== Process CSV to detect attacks and map to parents =====
# ===== Process CSV to detect attacks and map to parents =====
def process_csv(csv_path, source_pcap):
    print(f"[PROCESS] Reading CSV: {csv_path}")
    try:
        df = pd.read_csv(csv_path, low_memory=False)
        print(f"[PROCESS] Loaded CSV shape: {df.shape}")
    except Exception as e:
        print(f"[PROCESS] ERROR reading CSV: {csv_path} - {e}")
        return False, None

    url_col = find_url_column(df)
    dst_ip_col_candidates = [c for c in df.columns if ("dst" in c.lower() or "destination" in c.lower()) and "ip" in c.lower()]
    dst_ip_col = dst_ip_col_candidates[0] if dst_ip_col_candidates else None
    print(f"[PROCESS] url_col={url_col}, dst_ip_col={dst_ip_col}")

    # Build X
    if FEATURE_NAMES:
        for f in FEATURE_NAMES:
            if f not in df.columns:
                df[f] = 0.0
        X = df[FEATURE_NAMES].copy()
    else:
        X = df.select_dtypes(include=[np.number]).copy()
        if X.shape[1] == 0:
            print("[PROCESS] No numeric features found; skipping", csv_path)
            return False, None

    X = X.apply(pd.to_numeric, errors="coerce").fillna(0)
    X.replace([np.inf, -np.inf], 0, inplace=True)
    try:
        X = X.astype(np.float32)
    except Exception:
        pass
    
    print(f"[PROCESS] Feature Matrix X shape: {X.shape}")

    if model is None:
        print("[MODEL] Model not loaded; skipping prediction for", os.path.basename(csv_path))
        return False, None
    print(f"[MODEL] Predicting flows from: {os.path.basename(csv_path)}")
    try:
        preds = model.predict(X)
        probs = None
        if hasattr(model, "predict_proba"):
            try:
                proba_matrix = model.predict_proba(X)
                probs = [float(p[1]) if len(p) > 1 else float(p[0]) for p in proba_matrix]
            except Exception as pe:
                print(f"[MODEL] predict_proba unavailable, using binary predictions: {pe}")
        print(f"[MODEL] Predictions generated: {len(preds)}")
    except Exception as e:
        print(f"[MODEL] Prediction error: {e}")
        return False, None

    # load parent mappings once for speed
    mappings = load_all_parent_mappings()

    print("[PROCESS] Starting flow classification loop...")
    saved_alerts = 0
    saved_safe = 0

    for idx, pred in enumerate(preds):
        try:
            url_or_ip = normalize_url_from_row(df.iloc[idx], url_col, dst_ip_col)
        except Exception:
            url_or_ip = "unknown"

        # If the flow yields an IP, see if a parent maps to it
        parent = None
        # check direct match in mappings
        for p, sources in mappings.items():
            if str(url_or_ip) in [str(s) for s in sources]:
                parent = p
                break
        # if url_or_ip looks like a domain, check if there's a parent equal or substring
        if not parent and is_probably_domain(url_or_ip):
            # try matching exact or subdomain
            for p, sources in mappings.items():
                if p and (p == url_or_ip or url_or_ip.endswith("." + p)):
                    parent = p
                    break

        # final chosen label: prefer parent if available; else use url_or_ip
        label = parent if parent else url_or_ip
        
        # DEBUG: Print first few to see reasoning
        if idx < 3:
            print(f"[DEBUG FLOW {idx}] url_or_ip={url_or_ip} parent={parent} label={label} pred={pred}")

        confidence = probs[idx] if probs is not None and idx < len(probs) else None

        if int(pred) == 1:
            try:
                append_alert(label, source_pcap, csv_path, idx, confidence=confidence)
                saved_alerts += 1
            except Exception as e:
                print(f"[ERROR] processing alert: {e}")
        else:
            try:
                append_safe(label, source_pcap, csv_path, idx, confidence=confidence)
                saved_safe += 1
            except Exception as e:
                print(f"[ERROR] processing safe: {e}")

    print(f"[PROCESS] Done loop. Saved Alerts: {saved_alerts}, Saved Safe: {saved_safe}")

    # --- Pseudo-labeling for retraining ---
    try:
        # 0 -> BENIGN, 1 -> Attack (matching retrain_model.py logic)
        df["Label"] = ["Attack" if p == 1 else "BENIGN" for p in preds]
        
        # Save labeled copy
        labeled_csv_path = csv_path.replace(".csv", ".labeled.csv")
        df.to_csv(labeled_csv_path, index=False)
        print(f"[PROCESS] Saved labeled data to: {labeled_csv_path}")
        return True, labeled_csv_path
    except Exception as e:
        print(f"[PROCESS] Error saving labeled CSV: {e}")
        return False, None

# ===== Helper clean CSV_OUTPUT_DIR (only remove old CSVs before run) =====
def clean_csv_output_dir():
    try:
        for f in glob.glob(os.path.join(CSV_OUTPUT_DIR, "*.csv")):
            try:
                os.remove(f)
            except Exception:
                pass
        for f in glob.glob(os.path.join(CSV_OUTPUT_DIR, "*.processed")):
            try:
                os.remove(f)
            except Exception:
                pass
    except Exception as e:
        print("[CLEAN] Error cleaning CSV_OUTPUT_DIR:", e)

# ===== Check file readiness =====
def is_file_ready(filepath):
    """
    Check if a file is ready to be processed (not locked by TShark or another process).
    On Windows, attempting to rename the file to itself is a good check for exclusive access.
    """
    try:
        # If file is too new (created < 2s ago), it's probably just starting
        if time.time() - os.path.getmtime(filepath) < 2:
            return False
            
        # Try to rename to itself to check for locks
        os.rename(filepath, filepath)
        return True
    except OSError as e:
        # On Windows, error 32 is "process cannot access file because it is being used by another process"
        return False
    except Exception:
        return False

# ===== Watcher loop (full behavior) =====
def watcher_loop():
    seen = set()
    print("[WATCHER] Monitoring folder:", FLOW_CAPTURE_DIR)
    while True:
        try:
            pcaps = sorted(glob.glob(os.path.join(FLOW_CAPTURE_DIR, "*.pcap")))
            for pcap in pcaps:
                base = os.path.basename(pcap)
                if base in seen:
                    continue
                
                # Check if file is ready (finished writing)
                if not is_file_ready(pcap):
                    # print(f"[WATCHER] Skipping {base} - file is locked or busy.") # Verbose
                    continue

                print("[WATCHER] New pcap detected:", base)

                # Create isolated folder for this pcap
                pcap_stem = base.replace(".pcap", "")
                isolated_dir = os.path.join(FLOW_CAPTURE_DIR, f"{pcap_stem}_dir")
                try:
                    os.makedirs(isolated_dir, exist_ok=True)
                except Exception as e:
                    print("[WATCHER] Could not create isolated dir:", isolated_dir, e)
                    isolated_dir = os.path.join(FLOW_CAPTURE_DIR, f"tmp_{pcap_stem}_{int(time.time())}")
                    os.makedirs(isolated_dir, exist_ok=True)

                isolated_pcap_path = os.path.join(isolated_dir, base)
                try:
                    shutil.copy2(pcap, isolated_pcap_path)
                except Exception as e:
                    print("[WATCHER] Could not copy pcap:", e)
                    continue

                # Clean CSV output dir so only new CSVs appear
                clean_csv_output_dir()

                # Run CICFlowMeter on isolated folder
                ok, info = run_nfstream(isolated_dir, CSV_OUTPUT_DIR)
                if not ok:
                    print("[WATCHER] CICFlowMeter failed for", base, "; info:", str(info))
                    # keep isolated_dir if debugging
                    if not KEEP_ISOLATED_DIR:
                        try:
                            shutil.rmtree(isolated_dir)
                        except Exception:
                            pass
                    continue

                # process produced CSVs (only those created now)
                csvs = sorted(glob.glob(os.path.join(CSV_OUTPUT_DIR, "*.csv")))
                if not csvs:
                    print("[WATCHER] No CSVs produced for", base)
                all_processed_ok = True
                for csvfile in csvs:
                    processed_marker = csvfile + ".processed"
                    if os.path.exists(processed_marker):
                        continue
                    print("[WATCHER] Processing CSV file:", os.path.basename(csvfile))
                    try:
                        ok_proc, labeled_file = process_csv(csvfile, pcap)
                        if ok_proc:
                            try:
                                open(processed_marker, "w").close()
                                # Copy to staging for retraining
                                if labeled_file and os.path.exists(labeled_file):
                                    staging_path = os.path.join(STAGING_DIR, os.path.basename(labeled_file))
                                    shutil.copy2(labeled_file, staging_path)
                                    print(f"[WATCHER] Staged {os.path.basename(labeled_file)} for retraining.")
                                    # clean up local labeled file
                                    try:
                                        os.remove(labeled_file)
                                    except:
                                        pass
                                else:
                                    print("[WATCHER] Warning: No labeled file returned to stage.")

                            except Exception as e:
                                print(f"[WATCHER] Error staging CSV: {e}")
                        else:
                            all_processed_ok = False
                    except Exception as e:
                        print("[WATCHER] Error processing CSV:", csvfile, e)
                        all_processed_ok = False

                # If everything processed successfully, move original pcap to processed folder
                if all_processed_ok:
                    dest = os.path.join(PROCESSED_DIR, base)
                    moved = False
                    for attempt in range(5):
                        try:
                            if os.path.exists(dest):
                                os.remove(dest) # Overwrite if exists
                            shutil.move(pcap, dest)
                            print(f"[WATCHER] Moved pcap to processed: {dest}")
                            moved = True
                            break
                        except Exception as e:
                            print(f"[WATCHER] Attempt {attempt+1}/5: Could not move pcap ({e}). Retrying...")
                            time.sleep(1.0)
                    
                    if not moved:
                        print(f"[WATCHER] Failed to move {base} after multiple attempts.")
                    seen.add(base)
                else:
                    print("[WATCHER] Processing failed for some CSVs; leaving pcap for retry.")

                # remove isolated folder unless debugging
                if not KEEP_ISOLATED_DIR:
                    try:
                        shutil.rmtree(isolated_dir)
                    except Exception:
                        pass
            time.sleep(POLL_INTERVAL)
        except KeyboardInterrupt:
            print("[WATCHER] KeyboardInterrupt - exiting watcher.")
            break
        except Exception as e:
            print("[WATCHER] Exception in watcher loop:", e)
            time.sleep(POLL_INTERVAL)

# ===== Background Threads (Reloader & Scheduler) =====
class ModelReloader(threading.Thread):
    def __init__(self, interval=60):
        super().__init__(daemon=True)
        self.interval = interval
        self.last_mtime = 0
        if os.path.exists(MODEL_PATH):
            self.last_mtime = os.path.getmtime(MODEL_PATH)

    def run(self):
        global model, last_model_update_time, FEATURE_NAMES
        print(f"[RELOADER] Monitoring {MODEL_PATH} every {self.interval}s")
        while True:
            time.sleep(self.interval)
            try:
                if not os.path.exists(MODEL_PATH):
                    continue
                current_mtime = os.path.getmtime(MODEL_PATH)
                if current_mtime > self.last_mtime:
                    print(f"[RELOADER] Detected model change. Reloading...")
                    try:
                        from xgboost import XGBClassifier
                        new_model = XGBClassifier()
                        new_model.load_model(MODEL_PATH)
                        model = new_model
                        self.last_mtime = current_mtime
                        last_model_update_time = datetime.fromtimestamp(current_mtime).isoformat()
                        FEATURE_NAMES = NFSTREAM_FEATURE_COLUMNS
                        
                        print(f"[RELOADER] Model reloaded successfully at {last_model_update_time}")
                    except Exception as e:
                        print(f"[RELOADER] Failed to reload model: {e}")
            except Exception as e:
                print(f"[RELOADER] Error: {e}")

class Scheduler(threading.Thread):
    def __init__(self, interval=config.RETRAIN_INTERVAL):
        super().__init__(daemon=True)
        self.interval = interval

    def run(self):
        print(f"[SCHEDULER] Retraining task scheduled every {self.interval}s")
        while True:
            time.sleep(self.interval)
            
            # Check if we have staged data
            staged_files = glob.glob(os.path.join(STAGING_DIR, "*.csv"))
            if not staged_files:
                print("[SCHEDULER] No new data in staging. Skipping retraining.")
                continue

            print(f"[SCHEDULER] Found {len(staged_files)} new CSVs. Preparing for retraining...")
            
            # Create timestamped folder
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            batch_dir = os.path.join(TRAINING_DATA_DIR, ts)
            os.makedirs(batch_dir, exist_ok=True)
            
            # Merge CSVs
            try:
                dfs = []
                for f in staged_files:
                    try:
                        df = pd.read_csv(f, low_memory=False)
                        dfs.append(df)
                    except Exception:
                        pass
                
                if dfs:
                    merged_df = pd.concat(dfs, ignore_index=True)
                    merged_path = os.path.join(batch_dir, "merged_training.csv")
                    merged_df.to_csv(merged_path, index=False)
                    print(f"[SCHEDULER] Saved merged training data to {merged_path}")
                    
                    # Clear staging
                    for f in staged_files:
                        try:
                            os.remove(f)
                        except Exception:
                            pass
                    
                    # Trigger retraining
                    print("[SCHEDULER] Triggering retraining script...")
                    script_path = config.RETRAIN_SCRIPT_PATH
                    
                    if os.path.exists(script_path):
                        try:
                            # Run synchronously and capture output
                            result = subprocess.run(
                                [sys.executable, script_path], 
                                capture_output=True, 
                                text=True,
                                check=False
                            )
                            
                            # Print Output to main console
                            print("="*20 + " RETRAINING RESULTS " + "="*20)
                            print(result.stdout)
                            if result.stderr:
                                print("[RETRAIN ERROR]", result.stderr)
                            print("="*60)
                            
                            # Also save to log for history
                            log_path = os.path.join(MODEL_TRAINING_DIR, "retrain_run.log")
                            with open(log_path, "w", encoding="utf-8") as f:
                                f.write(result.stdout)
                                if result.stderr:
                                    f.write("\nERROR:\n")
                                    f.write(result.stderr)

                        except Exception as e:
                            print(f"[SCHEDULER] Failed to run retraining: {e}")
                    else:
                        print(f"[SCHEDULER] Error: {script_path} not found.")
                else:
                    print("[SCHEDULER] No valid data found in staged files.")
            except Exception as e:
                print(f"[SCHEDULER] Error during data prep: {e}")

# ===== Persistence Loading =====
def load_existing_records():
    print("[INIT] Loading existing records from CSVs...")
    count_blocked = 0
    count_safe = 0
    
    # Load Alerts
    if os.path.exists(ALERTS_CSV):
        try:
            df = pd.read_csv(ALERTS_CSV)
            for _, row in df.iterrows():
                val = normalize_observable(row.get("parent_or_source", ""))
                if val:
                    if is_probably_domain(val):
                        blocked_parents.add(val)
                    else:
                        blocked_ips.add(val)
                    count_blocked += 1
        except Exception as e:
            print(f"[INIT] Error loading alerts: {e}")

    # Load Safe
    if os.path.exists(SAFE_CSV):
        try:
            df = pd.read_csv(SAFE_CSV)
            for _, row in df.iterrows():
                val = normalize_observable(row.get("parent_or_source", ""))
                if val:
                    if is_probably_domain(val):
                        safe_parents.add(val)
                    else:
                        safe_ips.add(val)
                    count_safe += 1
        except Exception as e:
            print(f"[INIT] Error loading safe flows: {e}")

    print(f"[INIT] Loaded {count_blocked} blocked items and {count_safe} safe items.")

# ===== Flask API =====
app = Flask("ai_alerts_parent_mode")
CORS(app, resources={r"/*": {"origins": config.ALLOWED_ORIGINS}})

@app.route("/alerts", methods=["GET"])
def get_alerts():
    """Return blocked parent domains (or IP fallback) and optional confidence scores."""
    with alerts_log_lock:
        parents = sorted(list(blocked_parents))
        ips = sorted(list(blocked_ips))
        all_blocked = set(parents) | set(ips)
        scores = {k: round(float(v), 4) for k, v in blocked_scores.items() if k in all_blocked}
        return jsonify({"blocked_parents": parents, "blocked_ips": ips, "scores": scores})

@app.route("/safe_flows", methods=["GET"])
def get_safe_flows():
    with safe_log_lock:
        parents = sorted(list(safe_parents - blocked_parents))
        ips = sorted(list(safe_ips - blocked_ips))
        all_safe = set(parents) | set(ips)
        scores = {k: round(float(v), 4) for k, v in safe_scores.items() if k in all_safe}
        return jsonify({"safe_parents": parents, "safe_ips": ips, "scores": scores})

@app.route("/safe_urls", methods=["GET"])
def safe_urls_alias():
    with safe_log_lock:
        urls = sorted(list(safe_parents - blocked_parents))
        scores = {k: round(float(v), 4) for k, v in safe_scores.items() if k in urls}
        return jsonify({"safe_urls": urls, "scores": scores})

@app.route("/unsafe_urls", methods=["GET"])
def unsafe_urls_alias():
    # Extension expects {"unsafe_urls": [...]} for domains
    with alerts_log_lock:
        return jsonify({"unsafe_urls": sorted(list(blocked_parents))})

@app.route("/unsafe_ips", methods=["GET"])
def get_unsafe_ips():
    with alerts_log_lock:
        return jsonify({"unsafe_ips": sorted(list(blocked_ips))})

@app.route("/safe_ips", methods=["GET"])
def get_safe_ips():
    with safe_log_lock:
        return jsonify({"safe_ips": sorted(list(safe_ips - blocked_ips))})

@app.route("/parent_mappings", methods=["GET"])
def parent_mappings():
    mappings = load_all_parent_mappings()
    return jsonify(mappings)

@app.route("/parent", methods=["POST"])
def parent_post():
    """
    Extension should POST JSON:
    { "parent": "example.com", "source": "1.2.3.4" }
    or send {"parent":"example.com","sources":["1.2.3.4","5.6.7.8"]}
    """
    data = request.get_json() or {}
    print(f"[DEBUG] Received /parent POST: {data}")
    parent = data.get("parent")
    source = data.get("source")
    sources = data.get("sources")
    if not parent:
        return jsonify({"error": "no parent provided"}), 400
    if sources and isinstance(sources, list):
        for s in sources:
            add_parent_mapping(parent, s)
    else:
        add_parent_mapping(parent, source)
    return jsonify({"message": "parent mapping saved", "parent": parent}), 200

def _is_authorized():
    if not config.API_TOKEN:
        return True
    return request.headers.get("X-API-Token", "") == config.API_TOKEN

@app.route("/block_manual", methods=["POST"])
def block_manual():
    if not _is_authorized():
        return jsonify({"error": "unauthorized"}), 401
    """
    Manually block an IP or Domain.
    Expects JSON: { "ip": "1.2.3.4" } or { "domain": "bad.com" }
    """
    data = request.get_json() or {}
    ip = normalize_observable(data.get("ip"))
    domain = normalize_observable(data.get("domain"))
    
    msg = []
    with alerts_log_lock:
        if ip:
            safe_ips.discard(ip)
            blocked_ips.add(ip)
            msg.append(f"Blocked IP: {ip}")
            # Persist to CSV
            row = {
                "timestamp": datetime.now().isoformat(),
                "parent_or_source": ip,
                "pcap": "manual_block",
                "csv": "manual_block",
                "flow_index": -1,
                "prediction": "ManualBlock"
            }
            header = not os.path.exists(ALERTS_CSV)
            pd.DataFrame([row]).to_csv(ALERTS_CSV, mode="a", index=False, header=header)
            
        if domain:
            safe_parents.discard(domain)
            blocked_parents.add(domain)
            msg.append(f"Blocked Domain: {domain}")
            # Persist to CSV
            row = {
                "timestamp": datetime.now().isoformat(),
                "parent_or_source": domain,
                "pcap": "manual_block",
                "csv": "manual_block",
                "flow_index": -1,
                "prediction": "ManualBlock"
            }
            header = not os.path.exists(ALERTS_CSV)
            pd.DataFrame([row]).to_csv(ALERTS_CSV, mode="a", index=False, header=header)
            
    if not msg:
        return jsonify({"error": "Provide 'ip' or 'domain'"}), 400
        
    return jsonify({"message": ", ".join(msg), "blocked_ips_count": len(blocked_ips), "blocked_parents_count": len(blocked_parents)})

@app.route("/last_cicflow_log", methods=["GET"])
@app.route("/last_nfstream_log", methods=["GET"])
def last_cicflow_log():
    out = ""
    try:
        if os.path.exists(LAST_NFSTREAM_LOG):
            with open(LAST_NFSTREAM_LOG, "r", encoding="utf-8") as f:
                out = f.read()
    except Exception:
        pass
    return jsonify({"stdout": out[:8000], "stderr": ""})

@app.route("/clear", methods=["POST"])
def clear_all():
    if not _is_authorized():
        return jsonify({"error": "unauthorized"}), 401
    with alerts_log_lock:
        blocked_parents.clear()
        blocked_ips.clear()
        blocked_scores.clear()
    with safe_log_lock:
        safe_parents.clear()
        safe_ips.clear()
        safe_scores.clear()
    for path in [ALERTS_CSV, SAFE_CSV]:
        try:
            if os.path.exists(path):
                os.remove(path)
        except Exception:
            pass
    return jsonify({"message": "Cleared lists."})

@app.route("/status", methods=["GET"])
def status():
    return jsonify({
        "watch_folder": FLOW_CAPTURE_DIR,
        "csv_folder": CSV_OUTPUT_DIR,
        "blocked_parents_count": len(blocked_parents),
        "safe_parents_count": len(safe_parents),
        "model_last_updated": last_model_update_time
    })

def start_flask():
    app.run(host=config.API_HOST, port=config.API_PORT, debug=False, use_reloader=False)

# ===== Main =====
if __name__ == "__main__":
    print("\n[MAIN] Starting AI pipeline (parent-mode).")
    print("CONFIG:")
    print(" FLOW_CAPTURE_DIR:", FLOW_CAPTURE_DIR)
    print(" CSV_OUTPUT_DIR:", CSV_OUTPUT_DIR)
    print(" PARENT_DIR:", PARENT_DIR)
    print(" ALERTS_CSV:", ALERTS_CSV)
    print(" SAFE_CSV:", SAFE_CSV)
    print(" MODEL_PATH:", MODEL_PATH)
    print(" NFSTREAM_TIMEOUT:", NFSTREAM_TIMEOUT, "seconds")
    print(" KEEP_ISOLATED_DIR:", KEEP_ISOLATED_DIR)
    print()

    # Load XGBoost model in the main process only (avoids NFStreamer spawn reloads)
    load_initial_model()

    # Load historical data
    load_existing_records()

    flask_thread = threading.Thread(target=start_flask, daemon=True)
    flask_thread.start()
    print(f"[MAIN] Flask API started on http://{config.API_HOST}:{config.API_PORT}")

    # Start autonomous threads
    reloader = ModelReloader(interval=config.RELOAD_INTERVAL)
    reloader.start()
    
    scheduler = Scheduler(interval=config.RETRAIN_INTERVAL)
    scheduler.start()

    watcher_loop()