from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_HERE = Path(__file__).resolve().parent
_SRC = _HERE.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from nodo_diag.ctest_runner import (  # noqa: E402
    DEFAULT_FOCUSED_TESTS,
    find_ctest_build_dir,
    find_repo_root,
    run_failed_ctests,
)


class FailingCTestDiagnostics(unittest.TestCase):
    def test_explicit_build_wins_and_cannot_silently_fall_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            selected = Path(tmp) / "external build"
            checkout = Path(tmp) / "checkout"
            fallback = checkout / "build"
            fallback.mkdir(parents=True)
            (fallback / "CTestTestfile.cmake").touch()
            with patch.dict(os.environ, NODO_CTEST_BUILD_DIR=str(selected)):
                with self.assertRaisesRegex(RuntimeError, "NODO_CTEST_BUILD_DIR"):
                    find_ctest_build_dir(checkout)
                selected.mkdir()
                (selected / "CTestTestfile.cmake").touch()
                self.assertEqual(find_ctest_build_dir(checkout), selected.resolve())

    def test_focused_ctests_generate_useful_output(self) -> None:
        repo_root = find_repo_root()
        build_dir = find_ctest_build_dir(repo_root)

        results = run_failed_ctests(build_dir, DEFAULT_FOCUSED_TESTS)

        self.assertEqual(len(results), len(DEFAULT_FOCUSED_TESTS))

        for result in results:
            combined_output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, combined_output)
            self.assertTrue(
                combined_output.strip(),
                msg=f"No diagnostic output captured for: {' '.join(result.command)}",
            )


if __name__ == "__main__":
    unittest.main()
