import requests
import json
from datetime import datetime

# CONFIGURATION
# Your Deployed URL:
API_URL = "https://webguard-ofao.onrender.com/api/ingest/unsafe-url"

def send_unsafe_url(url, risk_score, category="Phishing"):
    """
    Sends a detected unsafe URL to the FlowGuard AI backend.
    """
    payload = {
        "url": url,
        "riskScore": risk_score,  # 0.0 to 1.0
        "riskLevel": "High" if risk_score > 0.7 else "Medium" if risk_score > 0.4 else "Low",
        "category": category,
        "source": "model",
        "detectedAt": datetime.utcnow().isoformat() + "Z"
    }

    try:
        response = requests.post(API_URL, json=payload)
        
        if response.status_code == 200:
            print(f"✅ Successfully sent: {url}")
            print(f"   Response: {response.json()}")
        else:
            print(f"❌ Failed to send: {url}")
            print(f"   Status: {response.status_code}")
            print(f"   Error: {response.text}")
            
    except Exception as e:
        print(f"❌ Connection Error: {e}")

# EXAMPLE USAGE (Simulating the ML Model)
if __name__ == "__main__":
    print("🚀 ML Model Integration Test")
    print("----------------------------")
    
    # Example 1: High Risk Phishing Link
    send_unsafe_url(
        url="http://fake-login-page.com/secure", 
        risk_score=0.95, 
        category="Phishing"
    )

    # Example 2: Medium Risk Malware
    send_unsafe_url(
        url="http://suspicious-download.net/file.exe", 
        risk_score=0.65, 
        category="Malware"
    )
