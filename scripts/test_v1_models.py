"""Fail-closed controls for the TLC evidence collected by CI."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_v1_models as models


START = "Running breadth-first search Model-Checking\n"
SUCCESS = "Model checking completed. No error has been found.\n"
STATS = """\
18 states generated, 7 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 5.
Finished in 00s at (2026-12-19 00:00:00)
"""
WITNESS = """\
Error: Invariant NoDecisionWitness is violated.
Error: The behavior up to this point is:
"""


class TlcChecks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.trace = self.out / "trace.json"

    def test_tampered_jar_stops_before_execution(self):
        source = self.out / "local.jar"
        source.write_bytes(b"tampered")
        with patch.object(models, "urlopen") as net, patch.object(models.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "SHA256"):
                models.check(source, self.out / "results")
            net.assert_not_called()
            run.assert_not_called()

    def test_reject_old_evidence(self):
        self.trace.write_text("{}")
        with self.assertRaisesRegex(ValueError, "fresh"):
            models.check(None, self.out)

    def test_safety_requires_complete_exploration(self):
        run = {"kind": "safety", "exit": 0}
        models.validate(run, START + SUCCESS + STATS, self.trace)
        self.assertEqual((run["generated"], run["distinct"], run["depth"]), (18, 7, 5))
        for text in (START + SUCCESS, START + STATS, SUCCESS + STATS,
                     START + SUCCESS + STATS.replace("0 states left", "3 states left"),
                     START + SUCCESS + STATS.replace("7 distinct", "1 distinct")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                models.validate(run, text, self.trace)
        with self.assertRaises(ValueError):
            models.validate(dict(run, exit=1), START + SUCCESS + STATS, self.trace)

    def test_no_temporal_property_is_not_progress(self):
        run = {"kind": "temporal", "exit": 0}
        with self.assertRaisesRegex(ValueError, "temporal"):
            models.validate(run, START + SUCCESS + STATS, self.trace)

    def test_invariants_must_be_evaluated(self):
        run = {"kind": "safety", "module": "NodoProposerTraceV1", "distinct": 155}
        report = "".join(
            f"<{name} line 1 of module NodoProposerTraceV1>\n"
            "  line 2 of module NodoProposerTraceV1: 155\n"
            for name in ("Normalized", "RoundIndependent", "CorrectSigner"))
        models.check_coverage(run, report)
        for partial in ("", report.replace("155", "154"),
                        report.replace("CorrectSigner", "Unrelated")):
            with self.assertRaisesRegex(ValueError, "coverage"):
                models.check_coverage(run, partial)

    def test_unfair_control_must_fail_for_the_expected_property(self):
        run = {"kind": "unfair control", "exit": 13}
        for text in (SUCCESS, "Error: Temporal property RecoveryProgress was violated.\n"):
            with self.assertRaisesRegex(ValueError, "PostGstProgress"):
                models.validate(run, START + text + STATS, self.trace)

    def test_unrelated_violation_or_missing_witness_fails(self):
        run = {"kind": "witness", "exit": 12}
        for code, text in ((12, WITNESS.replace("NoDecisionWitness", "Agreement")),
                           (12, WITNESS + "Error: another violation\n"),
                           (0, SUCCESS), (1, WITNESS)):
            with self.subTest(text=text), self.assertRaises(ValueError):
                models.validate(dict(run, exit=code), START + text + STATS, self.trace)
        with self.assertRaises(FileNotFoundError):
            models.validate(run, START + WITNESS + STATS, self.trace)
        self.trace.write_text('{"counterexample":{"state":[[1,{"gst":false}]]}}')
        with self.assertRaisesRegex(ValueError, "GST"):
            models.validate(run, START + WITNESS + STATS, self.trace)


if __name__ == "__main__":
    unittest.main()
