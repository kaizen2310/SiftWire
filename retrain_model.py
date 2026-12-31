"""Top-level wrapper that runs the SafeBrowse training script."""

import runpy

import config

if __name__ == "__main__":
    runpy.run_path(config.RETRAIN_SCRIPT_PATH, run_name="__main__")
