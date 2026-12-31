"""Local Flask control service for rolling Tshark packet captures."""

from datetime import datetime
import os
import subprocess
import threading

from flask import Flask, jsonify
from flask_cors import CORS

import config

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": config.ALLOWED_ORIGINS}})

capture_process = None
is_running = False
iface = config.TSHARK_IFACE
save_dir = config.FLOW_CAPTURE_DIR
tshark_exe = config.TSHARK_EXE
capture_duration = config.TSHARK_CAPTURE_DURATION
os.makedirs(save_dir, exist_ok=True)


@app.route("/start_capture", methods=["POST"])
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
                tshark_exe,
                "-i", iface,
                "-a", f"duration:{capture_duration}",
                "-w", output_file,
            ]
            try:
                capture_process = subprocess.Popen(
                    cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                capture_process.wait()
            except Exception as exc:
                print(f"[TSHARK] Capture error: {exc}")
                is_running = False
                break

    thread = threading.Thread(target=capture_loop, daemon=True)
    thread.start()

    return jsonify({"message": "Started capturing"}), 200


@app.route("/stop_capture", methods=["POST"])
def stop_capture():
    global is_running, capture_process
    is_running = False
    if capture_process:
        capture_process.terminate()
        capture_process = None
    return jsonify({"message": "Stopped capturing"}), 200


@app.route("/status", methods=["GET"])
def status():
    return jsonify({
        "running": is_running,
        "iface": iface,
        "folder": save_dir,
        "tshark": tshark_exe,
        "duration_seconds": capture_duration,
    })


if __name__ == "__main__":
    print(f"[TSHARK] Service running on http://{config.TSHARK_HOST}:{config.TSHARK_PORT}")
    print(f"[TSHARK] Executable: {tshark_exe} | Interface: {iface} | Output: {save_dir}")
    app.run(host=config.TSHARK_HOST, port=config.TSHARK_PORT)
