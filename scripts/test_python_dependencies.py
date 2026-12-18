"""Check the tool locks and pip's rejection of a substituted wheel, offline."""

import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # From diagnostics.lock on Python 3.10.


ROOT = Path(__file__).resolve().parents[1]
LOCKS = ROOT / "tools/python"
REQUIREMENT = re.compile(
    r'([a-z0-9-]+)==([0-9]+(?:\.[0-9]+)+)'
    r'(?: ; (?:python_version < "3\.\d+"|sys_platform == "win32"))?'
    r'((?:\s+--hash=sha256:[0-9a-f]{64})+)'
)


class PythonToolTests(unittest.TestCase):
    def test_locks(self):
        expected = {"build": "setuptools", "coverage": "gcovr", "diagnostics": "pytest",
                    "pip": "pip", "vectors": "cryptography"}
        self.assertEqual({p.stem for p in LOCKS.glob("*.lock")}, set(expected))
        packages = {}
        for group, primary in expected.items():
            source = (LOCKS / f"{group}.lock").read_text(encoding="ascii")
            lines = [line for line in source.replace("\\\n", "").splitlines()
                     if line and not line.startswith("#")]
            self.assertEqual(lines[:2], ["--require-hashes", "--only-binary=:all:"])
            pins = set()
            for line in lines[2:]:
                match = REQUIREMENT.fullmatch(line)
                self.assertIsNotNone(match, f"{group}.lock: {line}")
                name, version, hashes = match.groups()
                self.assertNotIn(f"{name}=={version}", pins)
                pins.add(f"{name}=={version}")
                # A transitive tool shared across groups must have one lock.
                self.assertEqual(packages.setdefault(name, line), line)
                self.assertEqual(len(hashes.split()), len(set(hashes.split())))
            self.assertTrue(any(pin.startswith(primary + "==") for pin in pins))
            if group == "coverage":
                self.assertTrue(any(pin.startswith("coverage==") for pin in pins))
            if group == "build":
                with (ROOT / "diagnostics/python/pyproject.toml").open("rb") as stream:
                    requirements = tomllib.load(stream)["build-system"]["requires"]
                self.assertCountEqual(pins, requirements)

    def test_substituted_wheel(self):
        # Keep the exact filename expected by the installer. Require a hash
        # mismatch, not a resolver failure or an error opening the archive.
        lock = LOCKS / "pip.lock"
        content = lock.read_text(encoding="ascii")
        version = re.search(r"^pip==([\d.]+)", content, re.M)[1]
        expected = re.search(r"sha256:([0-9a-f]{64})", content)[1]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "accepted"
            wheel = Path(tmp) / f"pip-{version}-py3-none-any.whl"
            wheel.write_bytes(b"substituted data")
            result = subprocess.run(
                [sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check",
                 "--no-cache-dir", "download", "--no-index", "--find-links", tmp,
                 "--dest", dest, "-r", lock],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stdout)
            self.assertIn(hashlib.sha256(wheel.read_bytes()).hexdigest(), result.stdout)
            self.assertFalse((dest / wheel.name).exists())


if __name__ == "__main__":
    unittest.main()
