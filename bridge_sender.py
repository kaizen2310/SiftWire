import requests
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import sys

# ==============================================================================
# CONFIGURATION
# ==============================================================================

# 1. SOURCE: Your Friend's Local API (running ai_whole_pipeline.py)
LOCAL_API_BASE = "http://127.0.0.1:5001"
LOCAL_ALERTS_URL = f"{LOCAL_API_BASE}/alerts"
LOCAL_SAFE_URL = f"{LOCAL_API_BASE}/safe_urls"

# 2. DESTINATION: The Main Website
WEBSITE_BASE_URL = "https://webguard-ofao.onrender.com"
WEBSITE_UNSAFE_API = f"{WEBSITE_BASE_URL}/api/ingest/unsafe-url"
WEBSITE_SAFE_API = f"{WEBSITE_BASE_URL}/api/ingest/safe-url"

# How often to check for new data (in seconds)
CHECK_INTERVAL = 2

# ==============================================================================
# STATE TRACKING (To avoid re-sending the same URLs)
# ==============================================================================
sent_unsafe = set()
sent_safe = set()

def fetch_local_data(url):
    """Fetches JSON data from the local API."""
    try:
        resp = requests.get(url, timeout=2)
        if resp.status_code == 200:
            return resp.json()
    except Exception as e:
        # Connection refused is normal if pipeline isn't running yet
        pass
    return None

def get_domain(url):
    try:
        if not url.startswith("http"):
            url = "http://" + url
        return urlparse(url).netloc
    except:
        return url

def send_unsafe_to_website(url, risk_score=0.99, category="Malicious Flow"):
    """Sends unsafe URL to the website."""
    if not url or url == "unknown": return
    if not url.startswith("http"): url = f"http://{url}"
    
    domain = get_domain(url)
    
    payload = {
        "url": url,
        "domain": domain,
        "riskScore": float(risk_score),
        "riskLevel": "High",
        "category": category,
        "source": "friend_bridge",
        "detectedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    }
    try:
        resp = requests.post(WEBSITE_UNSAFE_API, json=payload, timeout=5)
        if resp.status_code in [200, 201]:
            print(f"[BRIDGE] >>> Sent UNSAFE: {url}")
        else:
            print(f"[BRIDGE] Failed UNSAFE {url} | Status: {resp.status_code}")
            print(f"[BRIDGE] Response: {resp.text}")
    except Exception as e:
        print(f"[BRIDGE] Error sending unsafe {url}: {e}")

def send_safe_to_website(url, category="Benign Flow"):
    """Sends safe URL to the website."""
    if not url or url == "unknown": return
    if not url.startswith("http"): url = f"http://{url}"

    domain = get_domain(url)

    payload = {
        "url": url,
        "domain": domain,
        "riskScore": 0.0,      # Low score for safe
        "riskLevel": "Low",    # Explicitly labeled Low
        "category": category,
        "source": "friend_bridge",
        "detectedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    }
    try:
        # WORKAROUND: The 'safe-url' endpoint is broken (500). 
        # But 'unsafe-url' accepts data if valid. We send it there with Low risk.
        resp = requests.post(WEBSITE_UNSAFE_API, json=payload, timeout=5)
        if resp.status_code in [200, 201]:
            print(f"[BRIDGE] >>> Sent SAFE: {url}")
        else:
            print(f"[BRIDGE] Failed SAFE {url} | Status: {resp.status_code}")
            print(f"[BRIDGE] Response: {resp.text}")
    except Exception as e:
        print(f"[BRIDGE] Error sending safe {url}: {e}")

def run_bridge():
    print(f"[BRIDGE] Starting Bridge Service...")
    print(f"[BRIDGE] Reading from: {LOCAL_API_BASE}")
    print(f"[BRIDGE] Sending to:   {WEBSITE_BASE_URL}")
    print(f"[BRIDGE] Press Ctrl+C to stop.\n")

    while True:
        try:
            # --- Process Unsafe Alerts ---
            data = fetch_local_data(LOCAL_ALERTS_URL)
            if data:
                # The API returns {"blocked_parents": [...], "blocked_ips": [...]}
                # User requested ONLY URLs (parents), no IPs.
                items = data.get("blocked_parents", [])
                
                for item in items:
                    if item not in sent_unsafe:
                        send_unsafe_to_website(item)
                        sent_unsafe.add(item)

            # --- Process Safe Flows ---
            data = fetch_local_data(LOCAL_SAFE_URL)
            if data:
                # The API returns {"safe_parents": [...], "safe_ips": [...]}
                # User requested ONLY URLs (parents), no IPs.
                items = data.get("safe_parents", [])
                
                for item in items:
                    if item not in sent_safe:
                        send_safe_to_website(item)
                        sent_safe.add(item)
            
            # In-place status update
            timestamp = datetime.now().strftime("%H:%M:%S")
            sys.stdout.write(f"\r[BRIDGE] Scanning for threats... (Last check: {timestamp})")
            sys.stdout.flush()
            
            time.sleep(CHECK_INTERVAL)
            
        except KeyboardInterrupt:
            print("\n[BRIDGE] Stopping.")
            break
        except Exception as e:
            print(f"[BRIDGE] Error in loop: {e}")
            time.sleep(CHECK_INTERVAL)

if __name__ == "__main__":
    run_bridge()