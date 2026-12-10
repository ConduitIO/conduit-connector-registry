#!/usr/bin/env python3
"""Run check-identity-patterns against each conduit ref in conduit-refs.txt.

Each ref builds main.go in a scratch module, so the registry go.mod is untouched.
Fails closed: every step must succeed, the built checker must exist, and the
negative control must fail with the checker's own rejection exit code (3) AND
its rejection message, so a missing binary or a build failure can never read as
"the bad pattern was rejected". Any exception exits non-zero.

Env (used by the self-tests): CHECK_REFS_FILE overrides the ref list.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REJECTED = 3
REJECTION_TEXT = "must pin both an owner and a repo"
ALTERNATION = (
    r"^https://github\.com/(?:ConduitIO/conduit-connector-bad/\.github/workflows/publish\.yml@refs/tags/"
    r"v[0-9]+\.[0-9]+\.[0-9]+|conduitio-labs/conduit-connector-bad/\.github/workflows/publish\.yml@refs/tags/v0\.3\.1)$"
)


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def check_ref(ref, neg_dir):
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        (tmp / "cmd" / "check-identity-patterns").mkdir(parents=True)
        shutil.copy(HERE / "main.go", tmp / "cmd" / "check-identity-patterns" / "main.go")
        for cmd in (
            ["go", "mod", "init", "checkpatterns"],
            ["go", "get", f"github.com/conduitio/conduit@{ref}"],
            ["go", "mod", "tidy"],
            ["go", "build", "-o", "chk", "./cmd/check-identity-patterns"],
        ):
            p = run(cmd, tmp)
            if p.returncode != 0:
                sys.exit(f"::error::conduit {ref}: `{' '.join(cmd)}` failed:\n{p.stdout}{p.stderr}")
        chk = tmp / "chk"
        if not (chk.is_file() and os.access(chk, os.X_OK)):
            sys.exit(f"::error::conduit {ref}: checker binary was not built")
        print(f"== conduit {ref}")
        p = run([str(chk), str(ROOT / "index")], tmp)
        print(p.stdout, end="")
        if p.returncode != 0:
            sys.exit(f"::error::conduit {ref}: entry patterns failed (exit {p.returncode}):\n{p.stderr}")
        n = run([str(chk), str(neg_dir)], tmp)
        if n.returncode != REJECTED or REJECTION_TEXT not in n.stdout:
            sys.exit(
                f"::error::conduit {ref}: negative control must exit {REJECTED} with {REJECTION_TEXT!r}; "
                f"got exit {n.returncode}:\n{n.stdout}{n.stderr}"
            )
        print("negative control (alternation pattern) rejected")


def main():
    refs_file = pathlib.Path(os.environ.get("CHECK_REFS_FILE", HERE / "conduit-refs.txt"))
    refs = [l.strip() for l in refs_file.read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if not refs:
        sys.exit("::error::no conduit refs listed")
    if shutil.which("go") is None:
        sys.exit("::error::go not found on PATH")
    with tempfile.TemporaryDirectory() as neg:
        neg = pathlib.Path(neg)
        (neg / "connectors").mkdir()
        (neg / "processors").mkdir()
        import json
        (neg / "connectors" / "bad.json").write_text(
            json.dumps({"name": "bad", "publisher": {"expectedIdentityPattern": ALTERNATION}})
        )
        for ref in refs:
            check_ref(ref, neg)


if __name__ == "__main__":
    main()
