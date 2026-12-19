"""Refuse incomplete replay, uninstrumented runs and stale evidence."""

from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_fuzz_coverage as audit


class ReplayTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.raw = b"\0\0example"
        (self.path / "case").write_bytes(self.raw)
        self.row = {"corpus": 0, "file": "case", "size": len(self.raw),
                    "sha256": sha256(self.raw).hexdigest(), "route": [0, 0],
                    "counts": [1, 1], "checks": {"Decoder": [0, 1]}}
        self.report = {"target": "example", "max_bytes": len(self.raw), "inputs": [self.row]}

    def replay(self):
        return audit.verify_replay(self.report, "example", len(self.raw), [self.path])

    def test_success_and_missing_nested_selector(self):
        self.assertEqual(self.replay(), {"Decoder"})
        self.row["counts"][-1] = 2
        with self.assertRaisesRegex(ValueError, "missing positive route"):
            self.replay()

    def test_no_execution_or_only_refusals(self):
        self.row["checks"] = {}
        with self.assertRaisesRegex(ValueError, "no decoder"):
            self.replay()
        self.row["checks"] = {"Decoder": [1, 0]}
        with self.assertRaisesRegex(ValueError, "missing positive route"):
            self.replay()

    def test_missing_and_duplicate_inputs(self):
        self.report["inputs"] = []
        with self.assertRaisesRegex(ValueError, "missing replay"):
            self.replay()
        self.report["inputs"] = [self.row, self.row]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.replay()

    def test_budget_and_substitution(self):
        (self.path / "case").write_bytes(self.raw + b"x")
        with self.assertRaisesRegex(ValueError, "invalid input"):
            self.replay()
        (self.path / "case").write_bytes(self.raw[:-1] + b"x")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            self.replay()

    def test_wrong_commit(self):
        with patch.dict(os.environ, GITHUB_SHA="different"), self.assertRaisesRegex(
                ValueError, "audited revision"):
            audit.revision()

    def test_missing_results_and_sanitizer_failure(self):
        log = self.path / "libfuzzer.log"
        stats = "#25 DONE cov: 19 ft: 45\nstat::number_of_executed_units: 25\n"
        log.write_text(stats)
        self.assertEqual(audit.fuzz_stats(log), {"executions": 25, "coverage": 19})
        for bad in ("", stats.replace("19", "0"), stats + "runtime error: bad input"):
            log.write_text(bad)
            with self.assertRaises(ValueError):
                audit.fuzz_stats(log)


if __name__ == "__main__":
    unittest.main()
