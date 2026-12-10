"""The driver must fail on a bogus ref and on a missing go, never pass.

Run: python3 cmd/check-identity-patterns/test_run.py
"""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
RUN = HERE / "run.py"


def drive(env_extra=None, path=None, refs=None):
    with tempfile.TemporaryDirectory() as t:
        env = dict(os.environ)
        if refs is not None:
            f = pathlib.Path(t) / "refs.txt"
            f.write_text(refs)
            env["CHECK_REFS_FILE"] = str(f)
        if path is not None:
            env["PATH"] = path
        return subprocess.run([sys.executable, str(RUN)], capture_output=True, text=True, env=env)


class DriverFailsClosed(unittest.TestCase):
    def test_bogus_ref(self):
        p = drive(refs="v9.9.9-doesnotexist\n")
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotIn("negative control (alternation pattern) rejected", p.stdout)

    def test_missing_go(self):
        with tempfile.TemporaryDirectory() as empty:
            p = drive(refs="v0.22.3\n", path=empty)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("go not found", p.stdout + p.stderr)

    def test_empty_refs(self):
        p = drive(refs="# nothing\n")
        self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
