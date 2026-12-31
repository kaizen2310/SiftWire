import requests
import json
from datetime import datetime, timezone

# Working Endpoint
URL = "https://webguard-ofao.onrender.com/api/ingest/unsafe-url"

dt = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

# Payload that LOOKS safe (Low score, Benign category)
# But sent to UNSAFE endpoint
payload = {
    "url": "http://cross-probe-safe.com",
    "domain": "cross-probe-safe.com",
    "riskScore": 0.01,
    "riskLevel": "Low",     # Trying "Low" / "Safe"
    "category": "Benign Flow",
    "source": "safebrowse_bridge",
    "detectedAt": dt
}

print(f"Sending SAFE payload to UNSAFE endpoint: {URL}")
try:
    r = requests.post(URL, json=payload, timeout=10)
    print(f"Status: {r.status_code}")
    print(f"Response: {r.text}")
except Exception as e:
    print(f"Error: {e}")
