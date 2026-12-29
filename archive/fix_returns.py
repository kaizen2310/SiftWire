import os

path = r"c:/Users/Lenovo/cp/ai_whole_pipeline.py"
with open(path, "r", encoding="utf-8") as f:
    content = f.read()

replacements = [
    (
        """        print("[PROCESS] ERROR reading CSV:", csv_path, e)
        return False""",
        """        print("[PROCESS] ERROR reading CSV:", csv_path, e)
        return False, None"""
    ),
    (
        """        if X.shape[1] == 0:
            print("[PROCESS] No numeric features found; skipping", csv_path)
            return False""",
        """        if X.shape[1] == 0:
            print("[PROCESS] No numeric features found; skipping", csv_path)
            return False, None"""
    ),
    (
        """    except Exception as e:
        print("[MODEL] Prediction error:", e)
        return False""",
        """    except Exception as e:
        print("[MODEL] Prediction error:", e)
        return False, None"""
    )
]

for target, replacement in replacements:
    if target in content:
        content = content.replace(target, replacement)
        print("Replaced a block")
    else:
        print("Target not found:", target)

with open(path, "w", encoding="utf-8") as f:
    f.write(content)
