"""Optional forwarding bridge from the local SiftWire API to the cloud dashboard."""

from datetime import datetime, timezone
import os
import sys
import time
from urllib.parse import urlparse

import requests

import config

LOCAL_API_BASE = config.BRIDGE_LOCAL_API_BASE
LOCAL_ALERTS_URL = f"{LOCAL_API_BASE}/alerts"
LOCAL_SAFE_URL = f"{LOCAL_API_BASE}/safe_urls"

WEBSITE_BASE_URL = config.BRIDGE_WEBSITE_BASE_URL.rstrip("/")
WEBSITE_UNSAFE_API = f"{WEBSITE_BASE_URL}/api/ingest/unsafe-url"
WEBSITE_SAFE_API = f"{WEBSITE_BASE_URL}/api/ingest/safe-url"

CHECK_INTERVAL = config.BRIDGE_CHECK_INTERVAL
SOURCE_LABEL = config.BRIDGE_SOURCE_LABEL
BRIDGE_API_KEY = os.environ.get("BRIDGE_API_KEY", "").strip()

sent_unsafe = set()
sent_safe = set()


def _build_headers():
    headers = {"Content-Type": "application/json"}
    if BRIDGE_API_KEY:
        headers["X-API-Key"] = BRIDGE_API_KEY
    return headers


def fetch_local_data(url):
    """Fetch JSON data from the local SiftWire API."""
    try:
        resp = requests.get(url, timeout=2)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


def get_domain(url):
    try:
        if not url.startswith("http"):
            url = "http://" + url
        return urlparse(url).netloc
    except Exception:
        return url


def _risk_level_for_score(score):
    if score >= 0.7:
        return "High"
    if score >= 0.4:
        return "Medium"
    return "Low"


def send_unsafe_to_website(url, risk_score=None, category="Malicious Flow"):
    """Send an unsafe parent domain to /api/ingest/unsafe-url."""
    if not url or url == "unknown":
        return
    if not url.startswith("http"):
        url = f"http://{url}"

    try:
        score = 0.99 if risk_score is None else max(0.0, min(1.0, float(risk_score)))
    except (TypeError, ValueError):
        score = 0.99

    domain = get_domain(url)
    payload = {
        "url": url,
        "domain": domain,
        "riskScore": score,
        "riskLevel": _risk_level_for_score(score),
        "category": category,
        "source": SOURCE_LABEL,
        "detectedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    try:
        resp = requests.post(
            WEBSITE_UNSAFE_API, json=payload, headers=_build_headers(), timeout=30
        )
        if resp.status_code in (200, 201):
            print(f"[BRIDGE] >>> Sent UNSAFE: {url}")
        else:
            print(f"[BRIDGE] Failed UNSAFE {url} | Status: {resp.status_code}")
            print(f"[BRIDGE] Response: {resp.text}")
    except Exception as exc:
        print(f"[BRIDGE] Error sending unsafe {url}: {exc}")


def send_safe_to_website(url, risk_score=None, category="Benign Flow"):
    """Send a safe parent domain directly to /api/ingest/safe-url."""
    if not url or url == "unknown":
        return
    if not url.startswith("http"):
        url = f"http://{url}"

    try:
        score = 0.0 if risk_score is None else max(0.0, min(1.0, float(risk_score)))
    except (TypeError, ValueError):
        score = 0.0

    domain = get_domain(url)
    payload = {
        "url": url,
        "domain": domain,
        "riskScore": score,
        "riskLevel": "Low",
        "category": category,
        "source": SOURCE_LABEL,
        "detectedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    try:
        resp = requests.post(
            WEBSITE_SAFE_API, json=payload, headers=_build_headers(), timeout=30
        )
        if resp.status_code in (200, 201):
            print(f"[BRIDGE] >>> Sent SAFE: {url}")
        else:
            print(f"[BRIDGE] Failed SAFE {url} | Status: {resp.status_code}")
            print(f"[BRIDGE] Response: {resp.text}")
    except Exception as exc:
        print(f"[BRIDGE] Error sending safe {url}: {exc}")


def run_bridge():
    print("[BRIDGE] Starting SiftWire Bridge Service...")
    print(f"[BRIDGE] Reading from: {LOCAL_API_BASE}")
    print(f"[BRIDGE] Sending to:   {WEBSITE_BASE_URL}")
    print(f"[BRIDGE] Source label: {SOURCE_LABEL}")
    print(f"[BRIDGE] API key set:  {bool(BRIDGE_API_KEY)}")
    print("[BRIDGE] Press Ctrl+C to stop.\n")

    while True:
        try:
            data = fetch_local_data(LOCAL_ALERTS_URL)
            if data:
                scores = data.get("scores") or {}
                for item in data.get("blocked_parents", []):
                    if item not in sent_unsafe:
                        send_unsafe_to_website(item, risk_score=scores.get(item))
                        sent_unsafe.add(item)

            data = fetch_local_data(LOCAL_SAFE_URL)
            if data:
                scores = data.get("scores") or {}
                for item in data.get("safe_urls", []):
                    if item not in sent_safe:
                        send_safe_to_website(item, risk_score=scores.get(item))
                        sent_safe.add(item)

            timestamp = datetime.now().strftime("%H:%M:%S")
            sys.stdout.write(f"\r[BRIDGE] Scanning for threats... (Last check: {timestamp})")
            sys.stdout.flush()

            time.sleep(CHECK_INTERVAL)
        except KeyboardInterrupt:
            print("\n[BRIDGE] Stopping.")
            break
        except Exception as exc:
            print(f"[BRIDGE] Error in loop: {exc}")
            time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    run_bridge()