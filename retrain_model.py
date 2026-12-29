import os
import runpy


PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
TRAINING_SCRIPT = os.path.join(
    os.path.dirname(PROJECT_DIR),
    "model_training",
    "retrain_model.py",
)


if __name__ == "__main__":
    runpy.run_path(TRAINING_SCRIPT, run_name="__main__")
