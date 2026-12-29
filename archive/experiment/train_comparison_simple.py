"""Simple comparison test - avoid special characters for output"""
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import time
import json

print("Starting nfstream vs CICFlowMeter comparison...")

# Paths
CICIDS_DIR = Path(r"D:\cp\CICIDS2017")
csv_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]

# nfstream-equivalent features
NFSTREAM_FEATURES = [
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

print("Loading CSV files...")
start_time = time.time()

dfs = []
for csv_file in csv_files:
    csv_path = CICIDS_DIR / csv_file
    if csv_path.exists():
        print(f"  {csv_file}")
        df = pd.read_csv(csv_path, low_memory=False)
        dfs.append(df)

data = pd.concat(dfs, ignore_index=True)
print(f"Total rows: {len(data)}")

# Clean
data.columns = data.columns.str.strip()
data.replace([np.inf, -np.inf], np.nan, inplace=True)
data.dropna(inplace=True)
print(f"After cleaning: {len(data)} rows")

# Encode labels
le = LabelEncoder()
data['Label_Encoded'] = le.fit_transform(data['Label'])
print(f"Classes: {len(le.classes_)}")

# Features
all_feature_cols = [col for col in data.columns if col not in ['Label', 'Label_Encoded', ' Label']]
available_nfstream_features = [f for f in NFSTREAM_FEATURES if f in data.columns]

print(f"All features: {len(all_feature_cols)}")
print(f"nfstream features: {len(available_nfstream_features)}")

# Prepare data
X_all = data[all_feature_cols].values
X_nf = data[available_nfstream_features].values
y = data['Label_Encoded'].values

# Split
X_all_train, X_all_test, y_train, y_test = train_test_split(
    X_all, y, test_size=0.2, random_state=42, stratify=y
)
X_nf_train, X_nf_test, _, _ = train_test_split(
    X_nf, y, test_size=0.2, random_state=42, stratify=y
)

print(f"Train samples: {len(X_all_train)}")
print(f"Test samples: {len(X_all_test)}")

# Train Model A (all features)
print("\nTraining Model A (all features)...")
model_all = XGBClassifier(
    n_estimators=100, max_depth=6, learning_rate=0.1,
    random_state=42, n_jobs=-1, eval_metric='mlogloss'
)
t_start = time.time()
model_all.fit(X_all_train, y_train)
train_time_all = time.time() - t_start
print(f"Training time: {train_time_all:.1f}s")

y_pred_all = model_all.predict(X_all_test)
acc_all = accuracy_score(y_test, y_pred_all)
prec_all = precision_score(y_test, y_pred_all, average='weighted', zero_division=0)
rec_all = recall_score(y_test, y_pred_all, average='weighted')
f1_all = f1_score(y_test, y_pred_all, average='weighted')

print(f"Accuracy:  {acc_all*100:.2f}%")
print(f"Precision: {prec_all*100:.2f}%")
print(f"Recall:    {rec_all*100:.2f}%")
print(f"F1-Score:  {f1_all*100:.2f}%")

# Train Model B (nfstream features)
print(f"\nTraining Model B ({len(available_nfstream_features)} nfstream features)...")
model_nf = XGBClassifier(
    n_estimators=100, max_depth=6, learning_rate=0.1,
    random_state=42, n_jobs=-1, eval_metric='mlogloss'
)
t_start = time.time()
model_nf.fit(X_nf_train, y_train)
train_time_nf = time.time() - t_start
print(f"Training time: {train_time_nf:.1f}s")

y_pred_nf = model_nf.predict(X_nf_test)
acc_nf = accuracy_score(y_test, y_pred_nf)
prec_nf = precision_score(y_test, y_pred_nf, average='weighted', zero_division=0)
rec_nf = recall_score(y_test, y_pred_nf, average='weighted')
f1_nf = f1_score(y_test, y_pred_nf, average='weighted')

print(f"Accuracy:  {acc_nf*100:.2f}%")
print(f"Precision: {prec_nf*100:.2f}%")
print(f"Recall:    {rec_nf*100:.2f}%")
print(f"F1-Score:  {f1_nf*100:.2f}%")

# Results
print("\n" + "="*60)
print("COMPARISON RESULTS")
print("="*60)
print(f"Model A ({len(all_feature_cols)} features) vs Model B ({len(available_nfstream_features)} features)")
print(f"Accuracy:   {acc_all*100:.2f}% vs {acc_nf*100:.2f}% (diff: {(acc_nf-acc_all)*100:+.2f}%)")
print(f"Precision:  {prec_all*100:.2f}% vs {prec_nf*100:.2f}% (diff: {(prec_nf-prec_all)*100:+.2f}%)")
print(f"Recall:     {rec_all*100:.2f}% vs {rec_nf*100:.2f}% (diff: {(rec_nf-rec_all)*100:+.2f}%)")
print(f"F1-Score:   {f1_all*100:.2f}% vs {f1_nf*100:.2f}% (diff: {(f1_nf-f1_all)*100:+.2f}%)")
print(f"Train Time: {train_time_all:.1f}s vs {train_time_nf:.1f}s (diff: {train_time_nf-train_time_all:+.1f}s)")

acc_diff_pct = ((acc_nf / acc_all) - 1) * 100 if acc_all > 0 else 0

# Verdict
print("\n" + "="*60)
print("VERDICT")
print("="*60)
if acc_diff_pct >= -3:
    print(f"SUCCESS! nfstream features are VIABLE!")
    print(f"Model B achieves {acc_nf*100:.2f}% accuracy ({acc_diff_pct:+.2f}% vs Model A)")
    print(f"RECOMMENDATION: Proceed with nfstream")
else:
    print(f"WARNING: nfstream features show {abs(acc_diff_pct):.2f}% accuracy drop")
    print(f"RECOMMENDATION: Investigate further")

# Save results to JSON
results = {
    "model_a": {
        "features": len(all_feature_cols),
        "accuracy": float(acc_all),
        "precision": float(prec_all),
        "recall": float(rec_all),
        "f1_score": float(f1_all),
        "train_time_seconds": float(train_time_all)
    },
    "model_b": {
        "features": len(available_nfstream_features),
        "accuracy": float(acc_nf),
        "precision": float(prec_nf),
        "recall": float(rec_nf),
        "f1_score": float(f1_nf),
        "train_time_seconds": float(train_time_nf)
    },
    "comparison": {
        "accuracy_diff_pct": float(acc_diff_pct),
        "viable": acc_diff_pct >= -3
    }
}

with open("D:/cp/comparison_results.json", "w") as f:
    json.dump(results, f, indent=2)

print(f"\nResults saved to: comparison_results.json")
print(f"Total time: {time.time() - start_time:.1f}s")
print("Done!")
