#!/usr/bin/env python3
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pq_ssh_check import parse_dump


class ParseTests(unittest.TestCase):
    def test_pq_first(self):
        r = parse_dump("kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n", "a.txt")
        self.assertEqual(r.verdict, "PQ-FIRST")

    def test_sntrup_counts_as_pq(self):
        r = parse_dump("kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n", "a.txt")
        self.assertEqual(r.verdict, "PQ-FIRST")

    def test_pq_not_first(self):
        r = parse_dump("kexalgorithms curve25519-sha256,mlkem768x25519-sha256\n", "a.txt")
        self.assertEqual(r.verdict, "PQ-NOT-FIRST")

    def test_classical_only(self):
        r = parse_dump("kexalgorithms curve25519-sha256,ecdh-sha2-nistp256\n", "a.txt")
        self.assertEqual(r.verdict, "CLASSICAL-ONLY")

    def test_config_style_case_insensitive(self):
        r = parse_dump("    KexAlgorithms curve25519-sha256\n", "a.txt")
        self.assertEqual(r.verdict, "CLASSICAL-ONLY")

    def test_negotiated_pq(self):
        r = parse_dump("debug1: kex: algorithm: mlkem768x25519-sha256\n", "a.log")
        self.assertEqual(r.verdict, "PQ-NEGOTIATED")

    def test_negotiated_classical(self):
        r = parse_dump("debug1: kex: algorithm: curve25519-sha256\n", "a.log")
        self.assertEqual(r.verdict, "CLASSICAL-NEGOTIATED")

    def test_silenced_warning_flagged(self):
        r = parse_dump("kexalgorithms curve25519-sha256\nwarnweakcrypto no-pq-kex\n", "a.txt")
        self.assertTrue(r.warning_silenced)
        self.assertIn("silencing", r.advice)

    def test_unknown_when_no_kex_data(self):
        r = parse_dump("host example.com\nuser bob\n", "a.txt")
        self.assertEqual(r.verdict, "UNKNOWN")

    def test_version_extracted(self):
        r = parse_dump("OpenSSH_9.6p1\nkexalgorithms curve25519-sha256\n", "a.log")
        self.assertEqual(r.openssh_version, "9.6")

    def test_draft_mlkem_name_counts(self):
        r = parse_dump("kexalgorithms mlkem1024nistp384-sha384,curve25519-sha256\n", "a.txt")
        self.assertEqual(r.verdict, "PQ-FIRST")


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "pq_ssh_check.py"), *args],
                              capture_output=True, text=True)

    def test_demo_exit_1_by_design(self):
        p = self.run_cli("--demo")
        self.assertEqual(p.returncode, 1)
        self.assertIn("CLASSICAL-ONLY", p.stdout)
        self.assertIn("PQ-NEGOTIATED", p.stdout)

    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "ok.txt"
            f.write_text("kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n")
            p = self.run_cli(str(f))
            self.assertEqual(p.returncode, 0)

    def test_missing_file_exit_2(self):
        p = self.run_cli("/nonexistent/nope.txt")
        self.assertEqual(p.returncode, 2)

    def test_json_output(self):
        p = self.run_cli("--demo", "--json")
        data = json.loads(p.stdout)
        self.assertEqual(len(data), 4)
        verdicts = {d["verdict"] for d in data}
        self.assertIn("PQ-FIRST", verdicts)
        self.assertIn("CLASSICAL-ONLY", verdicts)


if __name__ == "__main__":
    unittest.main(verbosity=2)
