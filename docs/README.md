# AI-Powered Network Traffic Analysis & Blocking System

> **Note (Legacy Documentation):** This document describes an earlier version of the project (Java `CICFlowMeter-4.0`, 20-minute retraining). For the current NFStream + XGBoost + Chrome MV3 + Cloud Dashboard documentation, see the root [`README.md`](../README.md).

This project implements a real-time network traffic analysis system that detects and blocks malicious traffic using an XGBoost machine learning model. It includes a browser extension for capturing traffic and a backend Python pipeline for processing, classification, and automatic model retraining.

## Features

- **Real-time Traffic Capture**: Uses `tshark` and a Chrome extension to capture network flows.
- **ML-Based Detection**: Classifies traffic as "Benign" or "Attack" using an XGBoost model trained on the CICIDS2017 dataset.
- **Automatic Retraining**: Every 20 minutes, the system gathers new data, merges it with historical data, and retrains the model to adapt to new threats.
- **Live Blocking**: Automatically blocks malicious IPs and parent domains.
- **Dashboard API**: Provides endpoints to view blocked/safe IPs and system status.

## Prerequisites

- **Python 3.8+**
- **Java Runtime Environment (JRE)** (for CICFlowMeter)
- **Wireshark / Tshark** (must be in system PATH)
- **CICFlowMeter-4.0** (Java tool for flow feature extraction)

## Installation

1.  **Clone/Download** the repository to `<PROJECT_ROOT>` (or adjust paths in `ai_whole_pipeline.py`).
2.  **Install Python Dependencies**:
    ```bash
    pip install flask flask-cors pandas numpy joblib xgboost scikit-learn
    ```
3.  **Setup CICFlowMeter**:
    - Ensure `CICFlowMeter-4.0.jar` and `jnetpcap` libraries are available.
    - Update `CICFLOW_LIB_DIR` and `JAVA_NATIVE_LIB_PATH` in `ai_whole_pipeline.py` if necessary.

## Usage

### 1. Start the Backend Pipeline
Run the main pipeline script. This starts the Flask server, the file watcher, the retraining scheduler, and the model reloader.

```bash
python ai_whole_pipeline.py
```

- **API**: `http://127.0.0.1:5001`
- **Watcher**: Monitors `flow_captures/` for new `.pcap` files.
- **Scheduler**: Runs every 20 minutes to retrain the model.

### 2. Load the Browser Extension
1.  Open Chrome and go to `chrome://extensions/`.
2.  Enable **Developer mode**.
3.  Click **Load unpacked**.
4.  Select the `final_tskark_extension` (or `tshark_extension`) folder.
5.  The extension will start capturing traffic and sending metadata to the backend.

## Project Structure

- **`ai_whole_pipeline.py`**: Main service. Handles API, pcap processing, and orchestration.
- **`../model_training/retrain_model.py`**: Isolated script for training the XGBoost model. Triggered automatically.
- **`../model_training/models/`**: Active and versioned training outputs.
- **`final_tskark_extension/`**: Source code for the Chrome extension.
- **`CICIDS2017/`**: Directory containing historical training data (CSVs).
- **`training_data/`**: Stores newly collected training data batches.
- **`flow_captures/`**: Temporary storage for captured `.pcap` files.
- **`cicflow_output/`**: Temporary storage for converted flow CSVs.
- **`parent/`**: JSON mappings of Parent Domains to Source IPs.

## Automatic Retraining
The system is designed to be self-improving:
1.  **Capture**: Traffic is captured and converted to CSV.
2.  **Staging**: Processed CSVs are copied to `training_data/staging`.
3.  **Retraining**: Every 20 minutes, `ai_whole_pipeline.py` triggers `../model_training/retrain_model.py`.
4.  **Update**: `../model_training/retrain_model.py` combines old + new data, trains a new model, and updates `../model_training/models/active/model_nfstream_features.json`.
5.  **Reload**: The running pipeline detects the new model file and reloads it instantly.

## Configuration
Check the `CONFIG` section in `ai_whole_pipeline.py` to adjust paths:
- `FLOW_CAPTURE_DIR`
- `CICFLOW_LIB_DIR`
- `MODEL_PATH`
