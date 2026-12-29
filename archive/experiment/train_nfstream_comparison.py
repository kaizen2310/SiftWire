"""
Comparison Test: CICFlowMeter (152 features) vs nfstream-equivalent (~30 features)

This script tests whether nfstream's simpler feature set can achieve
comparable accuracy to CICFlowMeter's 152 features using CICIDS2017 dataset.
"""

import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import time

print("=" * 80)
print("nfstream vs CICFlowMeter Feature Comparison Test")
print("=" * 80)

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

# nfstream-equivalent features (30 core features that nfstream provides)
NFSTREAM_FEATURES = [
    # Flow duration
    "Flow Duration",
    
    # Packet counts
    "Total Fwd Packets",
    "Total Backward Packets",
    
    # Byte counts
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    
    # Packet length stats
    "Fwd Packet Length Mean",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    
    # Flow rates
    "Flow Bytes/s",
    "Flow Packets/s",
    
    # IAT (Inter-Arrival Time) - timing between packets
    "Flow IAT Mean",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    
    # Protocol & Flags (nfstream can detect these)
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    
    # Additional metrics
    "Average Packet Size",
    "Fwd Avg Bytes/Bulk",
    "Bwd Avg Bytes/Bulk",
    
    # Subflow features
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
]

print("\n[1/6] Loading CICIDS2017 CSV files...")
start_time = time.time()

dfs = []
for csv_file in csv_files:
    csv_path = CICIDS_DIR / csv_file
    if csv_path.exists():
        print(f"  Loading {csv_file}...")
        df = pd.read_csv(csv_path, low_memory=False)
        dfs.append(df)
    else:
        print(f"  ⚠️  Skipping {csv_file} (not found)")

# Combine all dataframes
print(f"\n  Combining {len(dfs)} CSV files...")
data = pd.concat(dfs, ignore_index=True)
print(f"  ✓ Loaded {len(data):,} rows")

# Clean column names (remove leading/trailing spaces)
data.columns = data.columns.str.strip()

# Handle missing values and infinities
print("\n[2/6] Cleaning data...")
data.replace([np.inf, -np.inf], np.nan, inplace=True)
data.dropna(inplace=True)
print(f"  ✓ After cleaning: {len(data):,} rows")

# Encode labels
print("\n[3/6] Encoding labels...")
le = LabelEncoder()
data['Label_Encoded'] = le.fit_transform(data['Label'])
print(f"  ✓ Found {len(le.classes_)} classes: {list(le.classes_)}")

# Prepare datasets
print("\n[4/6] Preparing feature sets...")

# All features except Label columns
all_feature_cols = [col for col in data.columns if col not in ['Label', 'Label_Encoded', ' Label']]
print(f"  Total features available: {len(all_feature_cols)}")

# Filter to only available nfstream features
available_nfstream_features = [f for f in NFSTREAM_FEATURES if f in data.columns]
print(f"  nfstream-equivalent features available: {len(available_nfstream_features)}")

if len(available_nfstream_features) < len(NFSTREAM_FEATURES):
    missing = set(NFSTREAM_FEATURES) - set(available_nfstream_features)
    print(f"  Missing features: {missing}")

# Prepare X and y
X_all = data[all_feature_cols].values
X_nf = data[available_nfstream_features].values
y = data['Label_Encoded'].values

# Train-test split (80/20)
print("\n[5/6] Splitting data (80% train, 20% test)...")
X_all_train, X_all_test, y_train, y_test = train_test_split(
    X_all, y, test_size=0.2, random_state=42, stratify=y
)
X_nf_train, X_nf_test, _, _ = train_test_split(
    X_nf, y, test_size=0.2, random_state=42, stratify=y
)

print(f"  Training samples: {len(X_all_train):,}")
print(f"  Testing samples: {len(X_all_test):,}")

# Train models
print("\n[6/6] Training models...")
print("\n  Model A: ALL 152 Features")
print("  " + "-" * 50)
model_all = XGBClassifier(
    n_estimators=100,
    max_depth=6,
    learning_rate=0.1,
    random_state=42,
    n_jobs=-1,
    eval_metric='mlogloss'
)
train_start = time.time()
model_all.fit(X_all_train, y_train)
train_time_all = time.time() - train_start
print(f"  ✓ Training completed in {train_time_all:.2f}s")

# Predict and evaluate
y_pred_all = model_all.predict(X_all_test)
acc_all = accuracy_score(y_test, y_pred_all)
prec_all = precision_score(y_test, y_pred_all, average='weighted', zero_division=0)
rec_all = recall_score(y_test, y_pred_all, average='weighted')
f1_all = f1_score(y_test, y_pred_all, average='weighted')

print(f"  Accuracy:  {acc_all*100:.2f}%")
print(f"  Precision: {prec_all*100:.2f}%")
print(f"  Recall:    {rec_all*100:.2f}%")
print(f"  F1-Score:  {f1_all*100:.2f}%")

print(f"\n  Model B: {len(available_nfstream_features)} nfstream-equivalent Features")
print("  " + "-" * 50)
model_nf = XGBClassifier(
    n_estimators=100,
    max_depth=6,
    learning_rate=0.1,
    random_state=42,
    n_jobs=-1,
    eval_metric='mlogloss'
)
train_start = time.time()
model_nf.fit(X_nf_train, y_train)
train_time_nf = time.time() - train_start
print(f"  ✓ Training completed in {train_time_nf:.2f}s")

# Predict and evaluate
y_pred_nf = model_nf.predict(X_nf_test)
acc_nf = accuracy_score(y_test, y_pred_nf)
prec_nf = precision_score(y_test, y_pred_nf, average='weighted', zero_division=0)
rec_nf = recall_score(y_test, y_pred_nf, average='weighted')
f1_nf = f1_score(y_test, y_pred_nf, average='weighted')

print(f"  Accuracy:  {acc_nf*100:.2f}%")
print(f"  Precision: {prec_nf*100:.2f}%")
print(f"  Recall:    {rec_nf*100:.2f}%")
print(f"  F1-Score:  {f1_nf*100:.2f}%")

# Comparison
print("\n" + "=" * 80)
print("COMPARISON RESULTS")
print("=" * 80)
print(f"\nModel A (152 features) vs Model B ({len(available_nfstream_features)} features):\n")
print(f"{'Metric':<15} {'Model A':<15} {'Model B':<15} {'Difference':<15}")
print("-" * 60)
print(f"{'Accuracy':<15} {acc_all*100:>6.2f}%{'':<8} {acc_nf*100:>6.2f}%{'':<8} {(acc_nf-acc_all)*100:>+6.2f}%")
print(f"{'Precision':<15} {prec_all*100:>6.2f}%{'':<8} {prec_nf*100:>6.2f}%{'':<8} {(prec_nf-prec_all)*100:>+6.2f}%")
print(f"{'Recall':<15} {rec_all*100:>6.2f}%{'':<8} {rec_nf*100:>6.2f}%{'':<8} {(rec_nf-rec_all)*100:>+6.2f}%")
print(f"{'F1-Score':<15} {f1_all*100:>6.2f}%{'':<8} {f1_nf*100:>6.2f}%{'':<8} {(f1_nf-f1_all)*100:>+6.2f}%")
print(f"{'Train Time':<15} {train_time_all:>6.2f}s{'':<8} {train_time_nf:>6.2f}s{'':<8} {train_time_nf-train_time_all:>+6.2f}s")

# Verdict
print("\n" + "=" * 80)
print("VERDICT")
print("=" * 80)

acc_diff_pct = ((acc_nf / acc_all) - 1) * 100 if acc_all > 0 else 0

if acc_diff_pct >= -3:  # Within 3% is acceptable
    print(f"\n✅ SUCCESS! nfstream features are VIABLE!")
    print(f"   Model B achieves {acc_nf*100:.2f}% accuracy ({acc_diff_pct:+.2f}% vs Model A)")
    print(f"   This is within acceptable range (<3% difference)")
    print(f"\n✅ RECOMMENDATION: Proceed with nfstream!")
    print(f"   - Simpler: {len(available_nfstream_features)} features vs 152")
    print(f"   - Faster training: {train_time_nf:.1f}s vs {train_time_all:.1f}s")
    print(f"   - Works on Windows without tcpdump")
else:
    print(f"\n⚠️  nfstream features show {abs(acc_diff_pct):.2f}% accuracy drop")
    print(f"   This exceeds the 3% acceptable threshold")
    print(f"\n⚠️  RECOMMENDATION: Investigate which features are critical")
    print(f"   or consider hybrid approach")

total_time = time.time() - start_time
print(f"\n{'='*80}")
print(f"Total execution time: {total_time:.1f}s ({total_time/60:.1f} minutes)")
print(f"{'='*80}")

# Save models
print("\nSaving models...")
model_all.save_model("D:/cp/model_152_features.json")
model_nf.save_model("D:/cp/model_nfstream_features.json")
print("  ✓ Saved: model_152_features.json")
print(f"  ✓ Saved: model_nfstream_features.json")

print("\n🎉 Comparison complete!")
