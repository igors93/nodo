"""Regression tests for the native and Python coverage report contract."""

import json
from pathlib import Path
import tempfile
import unittest

from module_coverage import PACKAGE, markdown, summarize


def native(path, covered=1, total=2):
    return dict(filename=path, line_covered=covered, line_total=total,
                branch_covered=0, branch_total=2)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.native = [
            native("apps/cli/main.cpp"),
            native("src/crypto/hash.c"),
            native("src/node/Daemon.cpp", 3, 4),
            native("include/node/Daemon.hpp", 2, 2),
            native("src/node/Unused.cpp", 0, 14),
            native("src/node/consensus/Worker.cpp"),
        ]
        self.python = {
            (PACKAGE / "cli_runner.py").as_posix(): {
                "summary": dict(covered_lines=3, num_statements=5,
                                covered_branches=1, num_branches=2)
            }
        }
        for path in [*(item["filename"] for item in self.native), *self.python]:
            file = self.root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.touch()

    def summarize(self):
        for name, data in [("native", self.native), ("python", self.python)]:
            (self.root / f"{name}.json").write_text(json.dumps({"files": data}), encoding="utf-8")
        return summarize(self.root, self.root)

    def test_weighted_lines_unexecuted_files_and_nested_modules(self):
        reports = self.summarize()
        self.assertEqual(reports["C/C++"]["node"],
                         dict(files=3, line_covered=5, line_total=20,
                              branch_covered=0, branch_total=6))
        rendered = markdown(reports)
        self.assertIn("node/consensus", rendered)
        self.assertIn("apps/cli", rendered)
        self.assertIn("5/20 (25.0%)", rendered)
        self.assertIn("nodo_diag.cli_runner", rendered)
        self.assertIn("1/2 (50.0%)", rendered)

    def test_missing_translation_unit(self):
        self.native.pop()
        with self.assertRaisesRegex(ValueError, "Worker.cpp"):
            self.summarize()

    def test_missing_python_module(self):
        self.python.clear()
        with self.assertRaisesRegex(ValueError, "cli_runner.py"):
            self.summarize()

    def test_no_python_execution(self):
        next(iter(self.python.values()))["summary"].update(covered_lines=0, covered_branches=0)
        with self.assertRaisesRegex(ValueError, "no executed lines"):
            self.summarize()

    def test_no_native_execution(self):
        for record in self.native:
            record["line_covered"] = 0
        with self.assertRaisesRegex(ValueError, "no executed lines"):
            self.summarize()

    def test_duplicate_and_impossible_native_data(self):
        self.native.append(self.native[0])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.summarize()
        self.native.pop()
        self.native[0]["line_covered"] = 42
        with self.assertRaisesRegex(ValueError, "Invalid"):
            self.summarize()


if __name__ == "__main__":
    unittest.main()
