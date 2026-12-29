import glob
import json
import os
from datetime import datetime


PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_TRAINING_DIR = os.path.join(os.path.dirname(PROJECT_DIR), "model_training")
MODEL_VERSION_DIR = os.path.join(MODEL_TRAINING_DIR, "models", "versions")
ACTIVE_METADATA_PATH = os.path.join(
    MODEL_TRAINING_DIR, "models", "active", "model_nfstream_features.metrics.json"
)


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def fmt_accuracy(value):
    if isinstance(value, (int, float)):
        return f"{value * 100:.2f}%"
    return "unknown"


def print_model_row(metadata_path):
    metadata = load_json(metadata_path)
    if not metadata:
        print(f"{os.path.basename(metadata_path)} | unreadable metadata")
        return

    version = metadata.get("version", "unknown")
    created_at = metadata.get("created_at", "unknown")
    accuracy = fmt_accuracy(metadata.get("accuracy"))
    promoted = "yes" if metadata.get("promoted_to_active") else "no"
    benign = metadata.get("final_benign_rows", "unknown")
    attack = metadata.get("final_attack_rows", "unknown")
    features = metadata.get("features_used_count", "unknown")

    print(
        f"{version} | accuracy={accuracy} | active={promoted} | "
        f"rows B/A={benign}/{attack} | features={features} | created={created_at}"
    )


def main():
    print("Active model metadata")
    print("-" * 80)
    if os.path.exists(ACTIVE_METADATA_PATH):
        print_model_row(ACTIVE_METADATA_PATH)
    else:
        print("No active metadata found yet. Run model_training/retrain_model.py once to create it.")

    print()
    print("Versioned models")
    print("-" * 80)
    metadata_files = sorted(glob.glob(os.path.join(MODEL_VERSION_DIR, "*.metrics.json")))
    if not metadata_files:
        print("No version metadata files found yet.")
        return

    for metadata_path in metadata_files:
        print_model_row(metadata_path)


if __name__ == "__main__":
    main()
