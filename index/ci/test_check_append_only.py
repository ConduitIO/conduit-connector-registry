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


def msgs(findings):
    return [m for _, m in findings]


def version(entry, v):
    return next(x for x in entry["versions"] if x["version"] == v)


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.base = {"connectors/kafka.json": fixture("pr129-base-kafka.json")}

    def head(self):
        return copy.deepcopy(self.base)

    def test_pr129_fails_on_every_unyanked_version(self):
        findings = msgs(cao.compare(self.base, {"connectors/kafka.json": fixture("pr129-head-kafka.json")}))
        self.assertEqual(len(findings), 2 * len(YANKED), findings)
        for v in YANKED:
            self.assertTrue(any(f"version {v} yank removed or invalid" in f for f in findings), v)
            self.assertTrue(any(f"version {v} deprecated changed from true to false" in f for f in findings), v)

    def test_pr129_fixed_passes(self):
        # What #129 should have been: main plus the v0.20.1 entry.
        head = self.head()
        added = version(fixture("pr129-head-kafka.json"), "v0.20.1")
        head["connectors/kafka.json"]["versions"].append(added)
        self.assertEqual(msgs(cao.compare(self.base, head)), [])

    def test_unchanged_passes(self):
        self.assertEqual(msgs(cao.compare(self.base, self.head())), [])

    def test_version_removed(self):
        head = self.head()
        head["connectors/kafka.json"]["versions"] = [
            v for v in head["connectors/kafka.json"]["versions"] if v["version"] != "v0.20.0"
        ]
        self.assertEqual(msgs(cao.compare(self.base, head)), ["index/connectors/kafka.json: version v0.20.0 removed"])

    def test_entry_file_removed(self):
        findings = msgs(cao.compare(self.base, {}))
        self.assertEqual(len(findings), 1)
        self.assertIn("entry file removed", findings[0])

    def test_deprecated_removed_counts_as_false(self):
        head = self.head()
        del version(head["connectors/kafka.json"], "v0.15.0")["deprecated"]
        self.assertEqual(
            msgs(cao.compare(self.base, head)),
            ["index/connectors/kafka.json: version v0.15.0 deprecated changed from true to absent"],
        )

    def test_yank_reason_edit_allowed(self):
        head = self.head()
        version(head["connectors/kafka.json"], "v0.15.0")["yanked"]["reason"] = "reworded"
        self.assertEqual(msgs(cao.compare(self.base, head)), [])

    def test_new_yank_and_deprecation_allowed(self):
        head = self.head()
        v = version(head["connectors/kafka.json"], "v0.20.0")
        v["deprecated"] = True
        v["yanked"] = {"reason": "x", "yankedAt": "2026-12-06T00:00:00Z"}
        self.assertEqual(msgs(cao.compare(self.base, head)), [])

    def test_revocation_removed(self):
        self.base["connectors/kafka.json"]["revocation"] = {"reason": "key leak"}
        head = self.head()
        del head["connectors/kafka.json"]["revocation"]
        self.assertEqual(msgs(cao.compare(self.base, head)), ["index/connectors/kafka.json: revocation removed"])


    def with_duplicate(self, first):
        """kafka.json with an un-yanked copy of v0.14.1 before or after the yanked original."""
        head = self.head()
        versions = head["connectors/kafka.json"]["versions"]
        i = next(n for n, v in enumerate(versions) if v["version"] == "v0.14.1")
        copy_ = copy.deepcopy(versions[i])
        del copy_["yanked"]
        copy_["deprecated"] = False
        versions.insert(i if first else i + 1, copy_)
        return head

    def test_duplicate_unyanked_copy_first_fails(self):
        findings = cao.compare(self.base, self.with_duplicate(first=True))
        self.assertIn((cao.FATAL, "index/connectors/kafka.json: version v0.14.1 is listed more than once (head)"), findings)
        self.assertTrue(any("v0.14.1 yank removed" in m for m in msgs(findings)))

    def test_duplicate_unyanked_copy_last_fails(self):
        findings = cao.compare(self.base, self.with_duplicate(first=False))
        self.assertIn((cao.FATAL, "index/connectors/kafka.json: version v0.14.1 is listed more than once (head)"), findings)

    def test_duplicate_in_base_fails(self):
        self.base = {"connectors/kafka.json": self.with_duplicate(first=True)["connectors/kafka.json"]}
        findings = cao.compare(self.base, self.head())
        self.assertIn((cao.FATAL, "index/connectors/kafka.json: version v0.14.1 is listed more than once (base)"), findings)

    def test_invalid_yank_values_fail(self):
        for bad in (None, {}, False, {"reason": ""}, {"reason": "  "}, "yes"):
            with self.subTest(yanked=bad):
                head = self.head()
                version(head["connectors/kafka.json"], "v0.15.0")["yanked"] = bad
                self.assertEqual(
                    [k for k, _ in cao.compare(self.base, head)], [cao.UNYANK], bad
                )

    def test_tier_removed_or_changed_fails(self):
        self.base["connectors/kafka.json"]["tier"] = "certified"
        for change in ("remove", "community"):
            with self.subTest(change=change):
                head = self.head()
                if change == "remove":
                    del head["connectors/kafka.json"]["tier"]
                else:
                    head["connectors/kafka.json"]["tier"] = change
                findings = cao.compare(self.base, head)
                self.assertEqual([k for k, _ in findings], [cao.TIER], findings)

    def test_tier_added_allowed(self):
        head = self.head()
        head["connectors/kafka.json"]["tier"] = "certified"
        self.assertEqual(cao.compare(self.base, head), [])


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
            env={**os.environ, "INDEX_ALLOW_UNYANK": "", "INDEX_ALLOW_TIER_CHANGE": "", **env},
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
        self.assertIn("version v0.14.1 yank removed or invalid", p.stdout)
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


    def write_entry(self, fn):
        path = self.root / "index" / "connectors" / "kafka.json"
        data = json.loads(path.read_text())
        fn(data)
        path.write_text(json.dumps(data, indent=1) + "\n")

    def duplicate_first(self, data):
        versions = data["versions"]
        i = next(n for n, v in enumerate(versions) if v["version"] == "v0.14.1")
        c = copy.deepcopy(versions[i])
        del c["yanked"]
        c["deprecated"] = False
        versions.insert(i, c)

    def test_duplicate_not_waived_by_any_label(self):
        self.write_entry(self.duplicate_first)
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true", INDEX_ALLOW_TIER_CHANGE="true")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("listed more than once", p.stdout)

    def test_tier_change_needs_its_own_label(self):
        self.write_entry(lambda d: d.update(tier="certified"))
        self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "tier")
        base = self.git("rev-parse", "HEAD").strip()
        self.write_entry(lambda d: d.pop("tier"))
        self.assertEqual(self.run_check(base).returncode, 1)
        self.assertEqual(self.run_check(base, INDEX_ALLOW_UNYANK="true").returncode, 1)
        p = self.run_check(base, INDEX_ALLOW_TIER_CHANGE="true")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("registry/allow-tier-change", p.stdout)

    def sign(self, email="registry-signer@conduitdata.io", subject="chore(index): root-sign index/index.json"):
        (self.root / "index" / "index.json").write_text(json.dumps({"payload": {"n": self.git("rev-parse", "HEAD")}}))
        self.git("add", "index/index.json")
        self.git("-c", "user.name=s", "-c", f"user.email={email}", "commit", "-q", "-m", subject)
        return self.git("rev-parse", "HEAD").strip()

    def commit_pr129(self):
        self.apply_pr129()
        self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "pr129")

    def test_signed_base_catches_change_merged_after_signing(self):
        self.sign()
        self.commit_pr129()
        p = self.run_check("--signed-base")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(p.stdout.count("::error::"), 12, p.stdout)

    def test_signed_base_unchanged_passes(self):
        signed = self.sign()
        p = self.run_check("--signed-base")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn(signed, p.stdout)

    def test_signed_base_uses_the_last_signing(self):
        self.commit_pr129()
        self.sign()  # pr129 was signed in; nothing new since
        self.assertEqual(self.run_check("--signed-base").returncode, 0)

    def test_signed_base_missing_fails_closed(self):
        self.sign(email="someone@example.com")  # not the signer bot
        self.commit_pr129()
        p = self.run_check("--signed-base")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("no root-sign commit", p.stdout)

    def test_signed_base_hand_edited_index_fails_closed(self):
        self.sign()
        (self.root / "index" / "index.json").write_text("{}")
        self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "edit")
        p = self.run_check("--signed-base")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("changed outside index-sign", p.stdout)

if __name__ == "__main__":
    unittest.main()
