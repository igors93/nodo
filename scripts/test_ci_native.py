"""Regression checks for enforcing clean builds and complete test reports."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import check_storage_recovery as recovery
import ci_native as ci
import run_tsan as tsan


class NativeChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.checkout = self.root / "checkout"
        (self.checkout / "fuzz").mkdir(parents=True)
        (self.checkout / "fuzz/CodecFuzzer.cpp").touch()
        self.work = self.root / "test work"
        self.work.mkdir()

    def case(self, name, disabled=False):
        directory = self.work / name
        directory.mkdir()
        return {"name": name, "properties": [
            {"name": "WORKING_DIRECTORY", "value": str(directory)},
            {"name": "DISABLED", "value": disabled},
        ]}

    def test_workspace(self):
        with patch.object(ci, "ROOT", self.checkout):
            with self.assertRaises(ValueError):
                ci.new_workspace(self.checkout / "build")
            ci.new_workspace(self.root / "new")
            with self.assertRaises(ValueError):
                ci.new_workspace(self.root / "new")

    def test_inventory(self):
        with patch.object(ci, "ROOT", self.checkout):
            cases = [self.case(name) for name in sorted(ci.expected_tests())]
            with self.assertRaisesRegex(ValueError, "fuzz"):
                ci.validate_inventory(cases, self.work, False)
            cases.append(self.case("fuzz_Replay_codec"))
            self.assertEqual(len(ci.validate_inventory(cases, self.work, False)), len(cases))
            with self.assertRaises(ValueError):
                ci.validate_inventory(cases[1:], self.work, False)
            with self.assertRaises(ValueError):
                ci.validate_inventory(cases, self.work, True)
            cases.extend(self.case(name, True) for name in ci.POSIX_ONLY)
            self.assertEqual(len(ci.validate_inventory(cases, self.work, True)), 4)
            with self.assertRaises(ValueError):
                ci.validate_inventory(cases, self.work, False)
            cases[1]["properties"][0]["value"] = cases[0]["properties"][0]["value"]
            with self.assertRaisesRegex(ValueError, "working directory"):
                ci.validate_inventory(cases, self.work, True)

    @staticmethod
    def recovery_report(platform, config, mask):
        cases = []
        for count, outcome in sorted(recovery.CASES):
            height = 1 if outcome == "old" else count + 1
            cases.append({"count": count, "outcome": outcome, "height": height,
                          "cuts": 7 if platform == "windows" else 5,
                          **{field: str(height) * 64 for field in recovery.DIGESTS}})
        return {"schema": 1, "platform": platform, "cases": cases,
                "revision": "d" * 40, "config": config, "mask": mask}

    @patch("builtins.print")
    def test_recovery_matrix(self, _print):
        for job, platform in recovery.NATIVE.items():
            for config in ("Debug", "Release"):
                folder = self.work / f"recovery-{job}-{config}"
                folder.mkdir()
                for mask in (("windows",) if platform == "windows" else ("022", "077")):
                    report = self.recovery_report(platform, config, mask)
                    (folder / f"recovery-{mask}.json").write_text(json.dumps(report))
        sha = "d" * 40
        self.assertIn("14 native recovery reports", recovery.compare(self.work, sha))
        path = self.work / "recovery-macos-Release/recovery-077.json"
        original = path.read_text()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "Missing"):
            recovery.compare(self.work, sha)
        for key, value in (("revision", "0" * 40), ("platform", "linux"),
                           ("mask", "022"), ("config", "Debug")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                path.write_text(json.dumps({**json.loads(original), key: value}))
                recovery.compare(self.work, sha)
        for field in recovery.DIGESTS:
            report = json.loads(original)
            report["cases"][0][field] = "f" * 64
            path.write_text(json.dumps(report))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                recovery.compare(self.work, sha)

    def test_recovery_certification(self):
        path = self.work / "recovery-windows.json"
        raw = self.recovery_report("windows", "Debug", "windows")
        for key in ("config", "revision", "mask"):
            del raw[key]
        path.write_text(json.dumps(raw))
        with patch.object(recovery.sys, "platform", "win32"), patch.object(
                recovery, "revision", return_value="d" * 40):
            recovery.certify_report(path, "Debug", "windows")
            self.assertEqual(recovery.read_report(path),
                             self.recovery_report("windows", "Debug", "windows"))
            with self.assertRaisesRegex(ValueError, "fresh"):
                recovery.certify_report(path, "Release", "windows")
        path.write_text('{"cases": [], "cases": []}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            recovery.read_report(path)

    def test_recovery_case_validation(self):
        for mutate in (lambda rows: rows.pop(), lambda rows: rows.__setitem__(1, rows[0]),
                       lambda rows: rows[0].update(cuts=0), lambda rows: rows[1].update(height=3),
                       lambda rows: rows[1].update(qcs=""), lambda rows: rows[0].pop("mempool"),
                       lambda rows: rows[0].update(count=True), lambda rows: rows.__setitem__(0, []),
                       lambda rows: rows[0].update(outcome=[])):
            report = self.recovery_report("windows", "Debug", "windows")
            mutate(report["cases"])
            with self.assertRaises(ValueError):
                recovery.outcomes(report, "windows")

    def test_full_and_tsan_reports(self):
        path = self.root / "ctest.xml"
        case = '<testcase name="one" status="run">{}</testcase>'
        with patch.object(tsan, "expected_tests", return_value={"one"}):
            for body in ("", case.format("<skipped/>"), case.format("<failure/>"),
                         case.format("<error/>"), case.format("") * 2):
                path.write_text(f"<testsuite>{body}</testsuite>", encoding="utf-8")
                with self.assertRaises(ValueError):
                    ci.check_results(path, {"one"})
                with self.assertRaises(ValueError):
                    tsan.check_report(path)
            path.write_text("<testsuite>" + case.format("") + "</testsuite>", encoding="utf-8")
            ci.check_results(path, {"one"})
            tsan.check_report(path)

    @unittest.skipUnless(shutil.which("ctest") and shutil.which("cmake"),
                         "The devnet wrapper requires CTest and CMake")
    def test_four_validator_wrapper_requires_one_pass(self):
        bash = shutil.which("bash")
        if os.name == "nt":
            # Windows may resolve bash to the WSL launcher. Git Bash can run
            # the wrapper against the native CTest build directory.
            git = shutil.which("git")
            git_bash = Path(git).parents[1] / "bin/bash.exe" if git else None
            if git_bash and git_bash.is_file():
                bash = git_bash
        if not bash:
            self.skipTest("The devnet wrapper requires Bash")
        env = {**os.environ, "NODO_CMAKE_DIR": str(self.work), "PYTHON": sys.executable}
        name = "node_FourValidatorDevnetTests"
        passing = f'add_test({name} "cmake" "-E" "true")\n'
        failing = f'add_test({name} "cmake" "-E" "false")\n'
        for case, inventory in (
            ("absent", ""),
            ("disabled", passing + f"set_tests_properties({name} PROPERTIES DISABLED TRUE)\n"),
            ("skipped", failing + f"set_tests_properties({name} PROPERTIES SKIP_RETURN_CODE 1)\n"),
            ("failed", failing),
            ("duplicate", passing * 2),
            ("passed", passing),
        ):
            with self.subTest(case=case):
                (self.work / "CTestTestfile.cmake").write_text(inventory, encoding="utf-8")
                result = subprocess.run(
                    [bash, ci.ROOT / "scripts/devnet_real_four_node.sh"],
                    cwd=self.root, env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                self.assertEqual(result.returncode == 0, case == "passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
