import os
import sys

# Add current dir to sys.path so we can import ai_whole_pipeline
sys.path.append(r"C:\Users\Lenovo\cp")

try:
    import ai_whole_pipeline
except Exception as e:
    print(f"Failed to import ai_whole_pipeline: {e}")
    sys.exit(1)

# Target the specific CSV we found
csv_path = r"C:\Users\Lenovo\cp\cicflow_output\capture_2025-12-06_01-42-58.pcap_Flow.csv"
pcap_name = "manual_debug_test.pcap"

print(f"--- Starting reproduction test on {csv_path} ---")

if not os.path.exists(csv_path):
    print("Error: Target CSV file does not exist.")
    # Try to find *any* CSV in the dir
    import glob
    csvs = glob.glob(r"C:\Users\Lenovo\cp\cicflow_output\*.csv")
    if csvs:
        csv_path = csvs[0]
        print(f"Found alternative CSV: {csv_path}")
    else:
        print("No CSVs found in cicflow_output. Exiting.")
        sys.exit(1)

# printing model status
print(f"Model loaded? {ai_whole_pipeline.model is not None}")
if ai_whole_pipeline.model:
    try:
        print(f"Feature names count: {len(ai_whole_pipeline.model.feature_names_in_) if hasattr(ai_whole_pipeline.model, 'feature_names_in_') else 'Unknown'}")
    except:
        print("Could not access feature_names_in_")

# Run process_csv
try:
    print("Calling process_csv...")
    ok, labeled_path = ai_whole_pipeline.process_csv(csv_path, pcap_name)
    print(f"process_csv returned: ok={ok}, labeled_path={labeled_path}")

    with open("result.txt", "w") as rf:
        rf.write(f"OK: {ok}\nPATH: {labeled_path}\n")

except Exception as e:
    print(f"Exception during process_csv: {e}")
    with open("result.txt", "w") as rf:
        rf.write(f"EXCEPTION: {e}\n")
    import traceback
    traceback.print_exc()

print("--- Check if alerts/safe csv updated ---")
if os.path.exists(ai_whole_pipeline.ALERTS_CSV):
    print(f"alerts.csv exists. Size: {os.path.getsize(ai_whole_pipeline.ALERTS_CSV)}")
else:
    print("alerts.csv does NOT exist.")

if os.path.exists(ai_whole_pipeline.SAFE_CSV):
    print(f"safe.csv exists. Size: {os.path.getsize(ai_whole_pipeline.SAFE_CSV)}")
else:
    print("safe.csv does NOT exist.")
