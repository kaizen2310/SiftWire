import os

path = r"c:/Users/Lenovo/cp/ai_whole_pipeline.py"
with open(path, "r", encoding="utf-8") as f:
    content = f.read()

target1 = """    print(f"[PROCESS] Finished processing: {os.path.basename(csv_path)}  (flows: {len(preds)})")
    return True"""

replacement1 = """    # --- Pseudo-labeling for retraining ---
    try:
        # 0 -> BENIGN, 1 -> Attack (matching retrain_model.py logic)
        df["Label"] = ["Attack" if p == 1 else "BENIGN" for p in preds]
        
        # Save labeled copy
        labeled_csv_path = csv_path.replace(".csv", ".labeled.csv")
        df.to_csv(labeled_csv_path, index=False)
        print(f"[PROCESS] Saved labeled data to: {labeled_csv_path}")
        return True, labeled_csv_path
    except Exception as e:
        print(f"[PROCESS] Error saving labeled CSV: {e}")
        return False, None

    print(f"[PROCESS] Finished processing: {os.path.basename(csv_path)}  (flows: {len(preds)})")
    return True, None"""

if target1 in content:
    content = content.replace(target1, replacement1)
    print("Success 1")
else:
    print("Target 1 not found")

target2 = """                    print("[WATCHER] Processing CSV file:", os.path.basename(csvfile))
                    try:
                        ok_proc = process_csv(csvfile, pcap)
                        if ok_proc:
                            try:
                                open(processed_marker, "w").close()
                                # Copy to staging for retraining
                                staging_path = os.path.join(STAGING_DIR, os.path.basename(csvfile))
                                shutil.copy2(csvfile, staging_path)
                                print(f"[WATCHER] Staged {os.path.basename(csvfile)} for retraining.")
                            except Exception as e:
                                print(f"[WATCHER] Error staging CSV: {e}")
                        else:
                            all_processed_ok = False
                    except Exception as e:
                        print("[WATCHER] Error processing CSV:", csvfile, e)
                        all_processed_ok = False"""

replacement2 = """                    print("[WATCHER] Processing CSV file:", os.path.basename(csvfile))
                    try:
                        ok_proc, labeled_file = process_csv(csvfile, pcap)
                        if ok_proc:
                            try:
                                open(processed_marker, "w").close()
                                # Copy to staging for retraining
                                if labeled_file and os.path.exists(labeled_file):
                                    staging_path = os.path.join(STAGING_DIR, os.path.basename(labeled_file))
                                    shutil.copy2(labeled_file, staging_path)
                                    print(f"[WATCHER] Staged {os.path.basename(labeled_file)} for retraining.")
                                    # clean up local labeled file
                                    try:
                                        os.remove(labeled_file)
                                    except:
                                        pass
                                else:
                                    print("[WATCHER] Warning: No labeled file returned to stage.")

                            except Exception as e:
                                print(f"[WATCHER] Error staging CSV: {e}")
                        else:
                            all_processed_ok = False
                    except Exception as e:
                        print("[WATCHER] Error processing CSV:", csvfile, e)
                        all_processed_ok = False"""

if target2 in content:
    content = content.replace(target2, replacement2)
    print("Success 2")
else:
    print("Target 2 not found")

with open(path, "w", encoding="utf-8") as f:
    f.write(content)
