"""Regression checks for enforcing clean builds and complete test reports."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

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
