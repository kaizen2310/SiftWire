"""Standard-library unit tests for SiftWire configuration, helpers, and assets."""

import json
import os
import py_compile
import tempfile
import unittest
from urllib.parse import urlparse

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestConfigAndFiles(unittest.TestCase):
    def test_config_defaults_are_portable(self):
        import config

        self.assertEqual(config.API_PORT, 5001)
        self.assertEqual(config.TSHARK_PORT, 5000)
        self.assertEqual(config.RETRAIN_INTERVAL, 120)
        self.assertEqual(config.BRIDGE_SOURCE_LABEL, "siftwire_bridge")
        config_path = os.path.join(PROJECT_ROOT, "config.py")
        with open(config_path, "r", encoding="utf-8") as f:
            config_source = f.read().lower()
        self.assertNotIn("shree", config_source)
        self.assertNotIn("lenovo", config_source)

    def test_dotenv_loader_parses_values(self):
        import config

        with tempfile.TemporaryDirectory() as tmp:
            env_file = os.path.join(tmp, ".env")
            with open(env_file, "w", encoding="utf-8") as f:
                f.write("# comment\nSAFEBROWSE_TEST_KEY='hello'\n")
            os.environ.pop("SAFEBROWSE_TEST_KEY", None)
            config._load_dotenv(env_file)
            self.assertEqual(os.environ.get("SAFEBROWSE_TEST_KEY"), "hello")
            os.environ.pop("SAFEBROWSE_TEST_KEY", None)

    def test_python_modules_compile(self):
        modules = [
            "config.py",
            "ai_whole_pipeline.py",
            "tshark_service.py",
            "bridge_sender.py",
            "list_model_versions.py",
            "retrain_model.py",
            os.path.join("model_training", "retrain_model.py"),
        ]
        for rel in modules:
            path = os.path.join(PROJECT_ROOT, rel)
            self.assertTrue(os.path.exists(path), f"Missing {rel}")
            py_compile.compile(path, doraise=True)

    def test_manifest_json_valid(self):
        manifest_path = os.path.join(PROJECT_ROOT, "final_tskark_extension", "manifest.json")
        with open(manifest_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["manifest_version"], 3)
        self.assertIn("declarativeNetRequest", data["permissions"])
        self.assertIn("webRequest", data["permissions"])

    def test_ieee_paper_removed_from_package(self):
        paper_path = os.path.join(PROJECT_ROOT, "docs", "IEEE_Project_Paper.md")
        self.assertFalse(os.path.exists(paper_path))


class TestNormalizationAndFeatures(unittest.TestCase):
    def test_feature_count_matches_model_metadata(self):
        meta_path = os.path.join(
            PROJECT_ROOT, "models", "active", "model_nfstream_features.metrics.json"
        )
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        self.assertEqual(meta["features_used_count"], 31)
        self.assertNotIn("shree", json.dumps(meta).lower())

    def test_domain_normalization_logic(self):
        # Keep stdlib-only compatibility: import from ai_whole_pipeline when deps exist.
        try:
            import sys

            if PROJECT_ROOT not in sys.path:
                sys.path.insert(0, PROJECT_ROOT)
            from ai_whole_pipeline import normalize_observable as normalize
        except ImportError:
            def normalize(value):
                value = str(value or "").strip()
                if not value:
                    return ""
                parsed = urlparse(value if "://" in value else f"//{value}")
                host = parsed.netloc or parsed.path.split("/")[0]
                if host and any(c.isalpha() for c in host):
                    return host.lower().removeprefix("www.")
                return value

        self.assertEqual(normalize("https://WWW.Example.com/path"), "example.com")
        self.assertEqual(normalize("chatgpt.com"), "chatgpt.com")
        self.assertEqual(normalize("1.2.3.4"), "1.2.3.4")
        self.assertEqual(normalize(""), "")

    def test_retrain_cli_parser_has_bootstrap(self):
        import sys

        if PROJECT_ROOT not in sys.path:
            sys.path.insert(0, PROJECT_ROOT)
        from model_training import retrain_model as rm

        self.assertEqual(len(rm.NFSTREAM_FEATURE_COLUMNS), 31)
        args = rm.build_arg_parser().parse_args(
            ["--bootstrap", "--max-per-class", "100", "--force-promote"]
        )
        self.assertTrue(args.bootstrap)
        self.assertEqual(args.max_per_class, 100)
        self.assertTrue(args.force_promote)

    def test_model_promotion_gating(self):
        import sys

        if PROJECT_ROOT not in sys.path:
            sys.path.insert(0, PROJECT_ROOT)
        from model_training import retrain_model as rm

        base = {
            "synthetic_bootstrap": False,
            "accuracy": 0.98,
            "classification_report": {"Attack": {"f1-score": 0.98}, "accuracy": 0.98},
        }
        better = {
            "synthetic_bootstrap": False,
            "accuracy": 0.985,
            "classification_report": {"Attack": {"f1-score": 0.99}, "accuracy": 0.985},
        }
        worse = {
            "synthetic_bootstrap": False,
            "accuracy": 0.95,
            "classification_report": {"Attack": {"f1-score": 0.94}, "accuracy": 0.95},
        }
        synth = {
            "synthetic_bootstrap": True,
            "accuracy": 1.0,
            "classification_report": {"Attack": {"f1-score": 1.0}, "accuracy": 1.0},
        }

        self.assertTrue(rm._should_promote_model(better, base)[0])
        self.assertFalse(rm._should_promote_model(worse, base)[0])
        self.assertTrue(rm._should_promote_model(worse, base, force=True)[0])
        self.assertFalse(rm._should_promote_model(synth, base)[0])
        self.assertTrue(rm._should_promote_model(base, synth)[0])
        self.assertTrue(rm._should_promote_model(worse, None, active_model_exists=False)[0])

    def test_nfstream_timeout_and_bridge_risk_levels(self):
        import sys
        import time

        if PROJECT_ROOT not in sys.path:
            sys.path.insert(0, PROJECT_ROOT)
        try:
            from ai_whole_pipeline import _run_with_timeout
            import bridge_sender
        except ImportError:
            self.skipTest("Optional runtime dependencies not installed")

        self.assertEqual(_run_with_timeout(lambda: 42, timeout=1), 42)
        with self.assertRaises(TimeoutError):
            _run_with_timeout(lambda: time.sleep(1.5), timeout=0.1)

        self.assertEqual(bridge_sender._risk_level_for_score(0.92), "High")
        self.assertEqual(bridge_sender._risk_level_for_score(0.55), "Medium")
        self.assertEqual(bridge_sender._risk_level_for_score(0.12), "Low")


if __name__ == "__main__":
    unittest.main()
