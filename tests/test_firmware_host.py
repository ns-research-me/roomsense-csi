"""Permanent host-compiled firmware encoder attack tests (FW-01..FW-17).

Uses tests/fw_host_harness.cpp with a minimal mbedtls HMAC-SHA256 API stub so
the signed firmware path is compiled and executed on the host; emitted signed
JSON is verified independently by Python parse_frame (different HMAC code).
Skipped only when no host g++ is installed (CI installs g++ on ubuntu).
"""
from __future__ import annotations
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from csi.esp32_receiver import parse_frame

ROOT = Path(__file__).resolve().parents[1]
KEY = "k7Qm2Zx9Lp4Rt8Vw3Ny6Bc1Df5Gh0Jk2"  # gitleaks:allow
CASES = [
    "null_out", "small_cap", "null_id", "empty_id", "long_id", "quote_id",
    "newline_id", "backslash_id", "unicode_id", "max_id_ok", "short_auth",
    "long_auth", "trunc_cap", "unsigned_ok", "signed_ok", "signed_max_id",
]


@unittest.skipUnless(shutil.which("g++"), "host g++ unavailable")
class TestFirmwareHostSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.bin = Path(cls.tmp.name) / "fw_host_harness.exe"
        subprocess.run([
            "g++", "-std=c++11", "-I", str(ROOT / "tests" / "fw_host_include"),
            "-I", str(ROOT / "firmware"), str(ROOT / "tests" / "fw_host_harness.cpp"),
            "-o", str(cls.bin)], check=True, capture_output=True, text=True, timeout=60)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_case(self, name):
        return subprocess.run([str(self.bin), name], capture_output=True, text=True,
                              timeout=15)

    def test_all_host_encoder_cases(self):
        for case in CASES:
            with self.subTest(case=case):
                proc = self.run_case(case)
                self.assertEqual(proc.returncode, 0, proc.stderr[-300:])

    def test_unsigned_frame_is_valid_python_wire_frame(self):
        proc = self.run_case("unsigned_ok")
        self.assertEqual(proc.returncode, 0)
        line = proc.stdout.strip()
        self.assertLessEqual(len(line.encode()), 1460)
        frame = parse_frame(line.encode())
        self.assertEqual((frame.device_id, frame.n_subcarriers, frame.source),
                         ("CSI-01", 62, "esp32"))

    def test_signed_frame_hmac_verifies_in_independent_python_code(self):
        proc = self.run_case("emit_signed")
        self.assertEqual(proc.returncode, 0)
        raw = proc.stdout.strip().encode()
        self.assertLessEqual(len(raw), 1460)
        frame = parse_frame(raw, auth_keys={"CSI-01": KEY}, require_auth=True)
        self.assertEqual(frame.device_id, "CSI-01")
        # Tampering one byte (after auth is appended) must be rejected.
        self.assertRaises(Exception, parse_frame, raw.replace(b'"rssi":-47', b'"rssi":-46'),
                          auth_keys={"CSI-01": KEY}, require_auth=True)


if __name__ == "__main__":
    unittest.main()
