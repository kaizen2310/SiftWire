from flask import Flask, request, jsonify
from flask_cors import CORS
import subprocess
import threading
import os
import time
from datetime import datetime

app = Flask(__name__)
CORS(app)

capture_process = None
is_running = False
iface = "Wi-Fi"
save_dir = r"C:\Users\shree\projects\safebrowse\flow_captures" # ✅ where .pcap files will be stored
os.makedirs(save_dir, exist_ok=True)

# 🔹 Start capturing
@app.route('/start_capture', methods=['POST'])
def start_capture():
    global capture_process, is_running
    if is_running:
        return jsonify({"message": "Capture already running"}), 200

    is_running = True

    def capture_loop():
        global capture_process, is_running
        while is_running:
            timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            output_file = os.path.join(save_dir, f"capture_{timestamp}.pcap")
            cmd = [
                r"C:\Program Files\Wireshark\tshark.exe",  # ✅ path to tshark.exe
                "-i", iface,
                "-a", "duration:60",  # 1-minute capture
                "-w", output_file
            ]
            try:
                capture_process = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                capture_process.wait()
            except Exception as e:
                print("⚠️ Error:", e)
                break

    thread = threading.Thread(target=capture_loop, daemon=True)
    thread.start()

    return jsonify({"message": "Started capturing"}), 200


# 🔹 Stop capturing
@app.route('/stop_capture', methods=['POST'])
def stop_capture():
    global is_running, capture_process
    is_running = False
    if capture_process:
        capture_process.terminate()
        capture_process = None
    return jsonify({"message": "Stopped capturing"}), 200


# 🔹 Status check
@app.route('/status', methods=['GET'])
def status():
    return jsonify({"running": is_running, "iface": iface, "folder": save_dir})


if __name__ == "__main__":
    print("✅ Tshark service running on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000)
