"""check_append_only.py must refuse a removed version or a weakened yank.

testdata/pr129-base-kafka.json is index/connectors/kafka.json at c97d5ff (main
after #128 yanked v0.14.1-v0.18.0) and testdata/pr129-head-kafka.json is the
same file at f4dee36, the head connector-publish-action pushed for #129. That
pair is the regression this check exists for.

Run: python -m unittest discover -s index/ci
"""

import copy
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_append_only as cao  # noqa: E402

YANKED = ["v0.14.1", "v0.14.2", "v0.15.0", "v0.16.0", "v0.17.0", "v0.18.0"]


def fixture(name):
    return json.loads((HERE / "testdata" / name).read_text())


def version(entry, v):
    return next(x for x in entry["versions"] if x["version"] == v)


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.base = {"connectors/kafka.json": fixture("pr129-base-kafka.json")}

    def head(self):
        return copy.deepcopy(self.base)

    def test_pr129_fails_on_every_unyanked_version(self):
        findings = cao.compare(self.base, {"connectors/kafka.json": fixture("pr129-head-kafka.json")})
        self.assertEqual(len(findings), 2 * len(YANKED), findings)
        for v in YANKED:
            self.assertTrue(any(f"version {v} yanked removed" in f for f in findings), v)
            self.assertTrue(any(f"version {v} deprecated changed from true to false" in f for f in findings), v)

    def test_pr129_fixed_passes(self):
        # What #129 should have been: main plus the v0.20.1 entry.
        head = self.head()
        added = version(fixture("pr129-head-kafka.json"), "v0.20.1")
        head["connectors/kafka.json"]["versions"].append(added)
        self.assertEqual(cao.compare(self.base, head), [])

    def test_unchanged_passes(self):
        self.assertEqual(cao.compare(self.base, self.head()), [])

    def test_version_removed(self):
        head = self.head()
        head["connectors/kafka.json"]["versions"] = [
            v for v in head["connectors/kafka.json"]["versions"] if v["version"] != "v0.20.0"
        ]
        self.assertEqual(cao.compare(self.base, head), ["index/connectors/kafka.json: version v0.20.0 removed"])

    def test_entry_file_removed(self):
        findings = cao.compare(self.base, {})
        self.assertEqual(len(findings), 1)
        self.assertIn("entry file removed", findings[0])

    def test_deprecated_removed_counts_as_false(self):
        head = self.head()
        del version(head["connectors/kafka.json"], "v0.15.0")["deprecated"]
        self.assertEqual(
            cao.compare(self.base, head),
            ["index/connectors/kafka.json: version v0.15.0 deprecated changed from true to absent"],
        )

    def test_yank_reason_edit_allowed(self):
        head = self.head()
        version(head["connectors/kafka.json"], "v0.15.0")["yanked"]["reason"] = "reworded"
        self.assertEqual(cao.compare(self.base, head), [])

    def test_new_yank_and_deprecation_allowed(self):
        head = self.head()
        v = version(head["connectors/kafka.json"], "v0.20.0")
        v["deprecated"] = True
        v["yanked"] = {"reason": "x", "yankedAt": "2026-12-06T00:00:00Z"}
        self.assertEqual(cao.compare(self.base, head), [])

    def test_revocation_removed(self):
        self.base["connectors/kafka.json"]["revocation"] = {"reason": "key leak"}
        head = self.head()
        del head["connectors/kafka.json"]["revocation"]
        self.assertEqual(cao.compare(self.base, head), ["index/connectors/kafka.json: revocation removed"])


class CommandTest(unittest.TestCase):
    """The script end to end against a git base, the way index-schema.yml runs it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "index" / "ci").mkdir(parents=True)
        (self.root / "index" / "connectors").mkdir()
        shutil.copy(HERE / "check_append_only.py", self.root / "index" / "ci")
        shutil.copy(HERE / "testdata" / "pr129-base-kafka.json", self.root / "index" / "connectors" / "kafka.json")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
        self.base = self.git("rev-parse", "HEAD").strip()

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True, text=True).stdout

    def run_check(self, rev, **env):
        return subprocess.run(
            [sys.executable, str(self.root / "index" / "ci" / "check_append_only.py"), rev],
            capture_output=True,
            text=True,
            env={**os.environ, "INDEX_ALLOW_UNYANK": "", **env},
        )

    def apply_pr129(self):
        shutil.copy(HERE / "testdata" / "pr129-head-kafka.json", self.root / "index" / "connectors" / "kafka.json")

    def test_unchanged_passes(self):
        p = self.run_check(self.base)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_pr129_fails(self):
        self.apply_pr129()
        p = self.run_check(self.base)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(p.stdout.count("::error::"), 12, p.stdout)
        self.assertIn("version v0.14.1 yanked removed", p.stdout)
        self.assertIn("registry/allow-unyank", p.stderr)

    def test_pr129_with_opt_in_label_passes_with_warnings(self):
        self.apply_pr129()
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout.count("::warning::"), 12, p.stdout)

    def test_unknown_base_fails_closed(self):
        p = self.run_check("0" * 40)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("cannot compare", p.stdout)

    def test_missing_base_fails_closed(self):
        p = self.run_check("")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_unparseable_head_fails_closed(self):
        (self.root / "index" / "connectors" / "kafka.json").write_text("{")
        p = self.run_check(self.base)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
