import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import subprocess

import suro_utils
import verify_baseline


class SuroUtilsTests(unittest.TestCase):
    @patch("suro_utils.run_suro")
    def test_privileged_sha256_parses_digest_without_file_buffering(self, run_suro):
        run_suro.return_value = subprocess.CompletedProcess(
            args=["sha256sum", "/system/app/example.apk"],
            returncode=0,
            stdout="a" * 64 + "  /system/app/example.apk\n",
            stderr="",
        )
        self.assertEqual(suro_utils.calculate_suro_sha256("/system/app/example.apk"), "a" * 64)
        run_suro.assert_called_once_with(
            ["sha256sum", "/system/app/example.apk"], text=True, timeout=60
        )

    @patch("suro_utils.run_suro")
    def test_invalid_sha256_output_is_rejected(self, run_suro):
        run_suro.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="permission denied\n", stderr=""
        )
        with self.assertRaises(ValueError):
            suro_utils.calculate_suro_sha256("/system/app/example.apk")

    def test_atomic_json_write_round_trips(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "manifest.json"
            suro_utils.atomic_write_json(target, {"items": {"example": "b" * 64}})
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")),
                             {"items": {"example": "b" * 64}})


class BaselineValidationTests(unittest.TestCase):
    def test_accepts_valid_package_keyed_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "baseline.json"
            target.write_text(json.dumps({
                "schema_version": 1,
                "metadata": {"complete": True},
                "items": {"com.example.app": {"sha256": "C" * 64}},
                "artifacts": {"release.apk": {"sha256": "d" * 64}},
            }), encoding="utf-8")
            self.assertEqual(verify_baseline.load_baseline(target),
                             {"com.example.app": "c" * 64})

    def test_rejects_missing_digest_instead_of_treating_as_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "baseline.json"
            target.write_text(json.dumps({"items": {"release.apk": {"source": "github"}}}),
                              encoding="utf-8")
            with self.assertRaises(SystemExit):
                verify_baseline.load_baseline(target)

    def test_rejects_incomplete_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "baseline.json"
            target.write_text(json.dumps({
                "metadata": {"complete": False},
                "items": {"com.example.app": "a" * 64},
            }), encoding="utf-8")
            with self.assertRaises(SystemExit):
                verify_baseline.load_baseline(target)


if __name__ == "__main__":
    unittest.main()
