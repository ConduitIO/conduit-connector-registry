"""check_append_only.py must refuse a removed version or a weakened yank.

testdata/pr129-base-kafka.json is index/connectors/kafka.json at c97d5ff (main
after #128 yanked v0.14.1-v0.18.0) and testdata/pr129-head-kafka.json is the
same file at f4dee36, the head connector-publish-action pushed for #129. That
pair is the regression this check exists for.

Run: python -m unittest discover -s index/ci
"""

import contextlib
import copy
import html
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_append_only as cao  # noqa: E402

def simple_render(body):
    """A stand-in for GitHub's renderer where every line is a visible paragraph.

    Tests about which waivers apply use it; which lines GitHub shows is tested
    against captured renders in RenderedBodiesTest.
    """
    text = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    return "".join(f"<p>{html.escape(line)}</p>\n" for line in text.split("\n"))


YANKED = ["v0.14.1", "v0.14.2", "v0.15.0", "v0.16.0", "v0.17.0", "v0.18.0"]
UNYANK_BODY = "Why: reviewed.\n" + "\n".join(f"allow-unyank: kafka {v}" for v in YANKED) + "\n"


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

    def test_processor_and_connector_directives_do_not_collide(self):
        proc = ("processors/kafka.json", "v1", "yanked")
        conn = ("connectors/kafka.json", "v1", "yanked")
        self.assertEqual(cao.scope_directive(cao.UNYANK, proc), "allow-unyank: processors/kafka v1")
        self.assertFalse(cao.scoped(cao.UNYANK, proc, "allow-unyank: kafka v1", simple_render))
        self.assertFalse(cao.scoped(cao.UNYANK, conn, "allow-unyank: processors/kafka v1", simple_render))
        self.assertTrue(cao.scoped(cao.UNYANK, proc, "allow-unyank: processors/kafka v1", simple_render))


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

    def run_check(self, *args, render=simple_render, **env):
        """main() in process against this temporary repository; returns returncode/stdout/stderr."""
        out, err = io.StringIO(), io.StringIO()
        old = dict(os.environ)
        for k in ("GITHUB_STEP_SUMMARY", "INDEX_PR_BODY"):
            os.environ.pop(k, None)
        os.environ.update({"INDEX_ALLOW_UNYANK": "", "INDEX_ALLOW_TIER_CHANGE": "", **env})
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cao.main(["check_append_only.py", *args], root=self.root, render=render)
        finally:
            os.environ.clear()
            os.environ.update(old)
        return subprocess.CompletedProcess(args, rc, out.getvalue(), err.getvalue())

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
        self.assertIn("allow-unyank: kafka v0.14.1", p.stderr)

    def test_pr129_with_opt_in_label_passes_with_warnings(self):
        self.apply_pr129()
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY=UNYANK_BODY)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout.count("::warning::"), 12, p.stdout)

    def test_label_without_body_lines_fails(self):
        self.apply_pr129()
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("does not show the line `allow-unyank: kafka v0.14.1`", p.stdout)

    def test_label_waives_only_the_named_versions(self):
        self.apply_pr129()
        body = UNYANK_BODY.replace("allow-unyank: kafka v0.18.0\n", "")
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY=body)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(p.stdout.count("::error::"), 2, p.stdout)  # v0.18.0 yank + deprecation
        self.assertIn("v0.18.0", p.stdout)

    def test_crlf_body_at_pr_time(self):
        self.apply_pr129()
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY=UNYANK_BODY.replace("\n", "\r\n"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def broken_render(self, body):
        raise cao.RenderError("POST /markdown returned HTTP 502")

    def test_render_failure_waives_nothing_at_pr_time(self):
        self.apply_pr129()
        p = self.run_check(self.base, render=self.broken_render, INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY=UNYANK_BODY)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("cannot be rendered", p.stdout)

    def test_no_token_waives_nothing_at_pr_time(self):
        self.apply_pr129()
        p = self.run_check(self.base, render=None, INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY=UNYANK_BODY, GH_TOKEN="", GITHUB_REPOSITORY="")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("GITHUB_REPOSITORY/GH_TOKEN not set", p.stdout)

    def test_directive_hidden_by_the_renderer_waives_nothing(self):
        # The processing-instruction body from the captured renders: GitHub shows nothing.
        case = next(c for c in json.loads((HERE / "testdata" / "rendered-bodies.json").read_text())
                    if c["name"] == "processing instruction")
        self.write_entry(lambda d: next(v for v in d["versions"] if v["version"] == "v0.14.1").pop("yanked"))
        p = self.run_check(self.base, render=lambda body: case["html"], INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY=case["body"])
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("does not show the line `allow-unyank: kafka v0.14.1`", p.stdout)

    def test_body_line_must_name_the_connector(self):
        self.apply_pr129()
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY=UNYANK_BODY.replace("kafka", "postgres"))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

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
        self.assertEqual(self.run_check(base, INDEX_ALLOW_TIER_CHANGE="true").returncode, 1)  # no body line
        p = self.run_check(base, INDEX_ALLOW_TIER_CHANGE="true", INDEX_PR_BODY="allow-tier-change: kafka")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("registry/allow-tier-change", p.stdout)

    # --- before signing: the base is the verified signed payload -------------

    def signed_base(self):
        """What cmd/index-verify writes for a signed index whose payload is the base fixture."""
        path = self.root.parent / "signed-base.json"
        path.write_text(json.dumps({"connectors/kafka.json": fixture("pr129-base-kafka.json")}))
        return str(path)

    def commit(self, msg, email="t@t"):
        self.git("-c", "user.name=t", "-c", f"user.email={email}", "commit", "-qam", msg)
        return self.git("rev-parse", "HEAD").strip()

    def forge_signer_commit(self):
        """The forged-commit repro from the #130 review: signer-bot author, root-sign subject,
        a change to index/index.json. It used to make the un-yank the base."""
        (self.root / "index" / "index.json").write_text("{}\n")
        self.git("add", "index/index.json")
        self.git("-c", "user.name=conduit-registry-signer[bot]", "-c", "user.email=registry-signer@conduitdata.io",
                 "commit", "-q", "-m", "chore(index): root-sign index/index.json")

    @staticmethod
    def never_edited(number):
        return {"lastEditedAt": None, "mergedAt": "2026-12-06T00:00:00Z"}

    def check_signed(self, lookup=None, env=None, extra=None, bases=None, render=simple_render, edits=None):
        """Run main() in process so the PR lookup can be faked; returns (exit code, stdout)."""
        out = io.StringIO()
        old = dict(os.environ)
        os.environ.pop("GITHUB_STEP_SUMMARY", None)
        os.environ.update({"INDEX_ALLOW_UNYANK": "true", "INDEX_ALLOW_TIER_CHANGE": "true", **(env or {})})
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                base_args = [a for b in (bases or [self.signed_base()]) for a in ("--base-json", b)]
                rc = cao.main(["x", *base_args, *(extra or []), "--waivers-from-prs"], lookup=lookup, root=self.root, render=render,
                               edits=edits or self.never_edited)
        finally:
            os.environ.clear()
            os.environ.update(old)
        return rc, out.getvalue()

    def test_forged_signer_commit_does_not_move_the_base(self):
        self.apply_pr129()
        self.commit("un-yank")
        self.forge_signer_commit()
        rc, out = self.check_signed(lookup=lambda sha: [])
        self.assertEqual(rc, 1, out)
        self.assertIn("version v0.14.1 yank removed", out)

    def test_env_labels_do_not_waive_before_signing(self):
        # Both label env vars are set by check_signed; they must be ignored.
        self.apply_pr129()
        self.commit("un-yank")
        rc, out = self.check_signed(lookup=lambda sha: [])
        self.assertEqual(rc, 1, out)
        self.assertIn("did not come from a merged pull request", out)

    def pr(self, number, *labels, merged=True, body=UNYANK_BODY, body_html=None):
        return {"number": number, "merged_at": "2026-12-06T00:00:00Z" if merged else None,
                "labels": [{"name": n} for n in labels], "body": body,
                "body_html": simple_render(body) if body_html is None else body_html}

    def test_waiver_needs_the_body_line_in_the_pr(self):
        self.apply_pr129()
        sha = self.commit("un-yank")
        body = UNYANK_BODY.replace("allow-unyank: kafka v0.15.0\n", "")
        rc, out = self.check_signed(lookup=lambda c: [self.pr(7, "registry/allow-unyank", body=body)] if c == sha else [])
        self.assertEqual(rc, 1, out)
        self.assertIn("but does not show the line `allow-unyank: kafka v0.15.0`", out)

    def test_waiver_from_labeled_merged_pr(self):
        self.apply_pr129()
        sha = self.commit("un-yank")
        rc, out = self.check_signed(lookup=lambda c: [self.pr(7, "registry/allow-unyank")] if c == sha else [])
        self.assertEqual(rc, 0, out)
        self.assertIn("carries registry/allow-unyank", out)

    def test_crlf_body_at_signing_time(self):
        self.apply_pr129()
        sha = self.commit("un-yank")
        body = UNYANK_BODY.replace("\n", "\r\n")
        rc, out = self.check_signed(lookup=lambda c: [self.pr(7, "registry/allow-unyank", body=body)] if c == sha else [])
        self.assertEqual(rc, 0, out)

    def test_render_failure_waives_nothing_at_signing_time(self):
        self.apply_pr129()
        sha = self.commit("un-yank")

        pull = self.pr(7, "registry/allow-unyank")
        del pull["body_html"]
        rc, out = self.check_signed(lookup=lambda c: [pull] if c == sha else [])
        self.assertEqual(rc, 1, out)
        self.assertIn("has no body_html", out)

    def test_signing_time_uses_the_prs_body_html(self):
        # The raw body has the line, but GitHub's stored rendering does not
        # show it (collapsed <details>): nothing is waived.
        self.apply_pr129()
        sha = self.commit("un-yank")
        case = next(c for c in json.loads((HERE / "testdata" / "rendered-bodies.json").read_text())
                    if c["name"] == "inside collapsed details")
        pull = self.pr(7, "registry/allow-unyank", body=UNYANK_BODY, body_html=case["html"])
        rc, out = self.check_signed(lookup=lambda c: [pull] if c == sha else [])
        self.assertEqual(rc, 1, out)
        self.assertIn("does not show the line", out)

    def test_waiver_refused_when_body_edited_after_merge(self):
        self.apply_pr129()
        sha = self.commit("un-yank")
        lookup = lambda c: [self.pr(7, "registry/allow-unyank")] if c == sha else []  # noqa: E731
        merged = "2026-12-06T00:00:00Z"
        cases = {
            "edited after merge": ({"lastEditedAt": "2026-12-06T00:00:01Z", "mergedAt": merged}, 1, "edited after merge"),
            "edited before merge": ({"lastEditedAt": "2026-12-05T23:59:59Z", "mergedAt": merged}, 0, ""),
            "never edited": ({"lastEditedAt": None, "mergedAt": merged}, 0, ""),
            "no mergedAt": ({"lastEditedAt": None, "mergedAt": None}, 1, "no mergedAt"),
            "field missing": ({"mergedAt": merged}, 1, "cannot tell"),
        }
        for name, (info, want, needle) in cases.items():
            with self.subTest(name):
                rc, out = self.check_signed(lookup=lookup, edits=lambda n, info=info: info)
                self.assertEqual(rc, want, out)
                self.assertIn(needle, out)

        def boom(number):
            raise OSError("graphql down")

        rc, out = self.check_signed(lookup=lookup, edits=boom)
        self.assertEqual(rc, 1, out)
        self.assertIn("graphql down", out)

    def test_waiver_refused_without_label_or_merge(self):
        self.apply_pr129()
        sha = self.commit("un-yank")
        for pulls in ([self.pr(7)], [self.pr(7, "registry/allow-tier-change")], [self.pr(7, "registry/allow-unyank", merged=False)], []):
            with self.subTest(pulls=pulls):
                rc, out = self.check_signed(lookup=lambda c, p=pulls: p if c == sha else [])
                self.assertEqual(rc, 1, out)

    def test_waiver_lookup_failure_fails_closed(self):
        self.apply_pr129()
        self.commit("un-yank")

        def boom(sha):
            raise OSError("api down")

        rc, out = self.check_signed(lookup=boom)
        self.assertEqual(rc, 1, out)
        self.assertIn("api down", out)

    def test_waiver_needs_a_token_and_repository(self):
        self.apply_pr129()
        self.commit("un-yank")
        rc, out = self.check_signed(lookup=None, env={"GH_TOKEN": "", "GITHUB_REPOSITORY": ""})
        self.assertEqual(rc, 1, out)
        self.assertIn("GITHUB_REPOSITORY/GH_TOKEN not set", out)

    def test_waiver_follows_the_commit_that_introduced_the_finding(self):
        # A labeled PR adds a version; a later unlabeled direct push un-yanks.
        # The un-yank must be attributed to the later commit and fail.
        self.write_entry(lambda d: d["versions"].append({**d["versions"][-1], "version": "v9.9.9"}))
        labeled = self.commit("add v9.9.9")
        self.write_entry(lambda d: next(v for v in d["versions"] if v["version"] == "v0.14.1").pop("yanked"))
        self.commit("sneak un-yank")
        rc, out = self.check_signed(lookup=lambda c: [self.pr(8, "registry/allow-unyank")] if c == labeled else [])
        self.assertEqual(rc, 1, out)
        self.assertIn("did not come from a merged pull request", out)

    def test_waiver_survives_a_later_unrelated_commit(self):
        self.write_entry(lambda d: next(v for v in d["versions"] if v["version"] == "v0.14.1").pop("yanked"))
        unyank = self.commit("un-yank")
        self.write_entry(lambda d: d["versions"].append({**d["versions"][-1], "version": "v9.9.9"}))
        self.commit("add v9.9.9")
        rc, out = self.check_signed(lookup=lambda c: [self.pr(9, "registry/allow-unyank")] if c == unyank else [])
        self.assertEqual(rc, 0, out)

    def test_duplicate_not_waivable_before_signing(self):
        self.write_entry(self.duplicate_first)
        sha = self.commit("dup")
        rc, out = self.check_signed(lookup=lambda c: [self.pr(10, "registry/allow-unyank", "registry/allow-tier-change")])
        self.assertEqual(rc, 1, out)
        self.assertIn("listed more than once", out)

    # --- replay of an older signed envelope (#130 review, round 3) ----------

    def payload_entries(self, envelope_fixture):
        env = json.loads((HERE.parents[1] / "cmd" / "index-verify" / "testdata" / envelope_fixture).read_text())
        return {f"connectors/{c['name']}.json": c for c in env["payload"]["connectors"]}

    def write_base(self, name, entries):
        path = self.root.parent / name
        path.write_text(json.dumps(entries))
        return str(path)

    def unyank_on_v25(self):
        v25 = self.payload_entries("index-v25-be25789.json")["connectors/kafka.json"]
        unyanked = copy.deepcopy(v25)
        v = version(unyanked, "v0.14.1")
        del v["yanked"]
        v["deprecated"] = False
        (self.root / "index" / "connectors" / "kafka.json").write_text(json.dumps(unyanked, indent=1))
        self.commit("un-yank after replaying index.json")
        stale = self.write_base("stale.json", {"connectors/kafka.json": self.payload_entries("index-v23-51ed9b7.json")["connectors/kafka.json"]})
        published = self.write_base("published.json", {"connectors/kafka.json": v25})
        return stale, published

    def test_replayed_envelope_alone_misses_the_unyank(self):
        # The reviewer's replay: with only the replayed v23 payload (signed
        # before #128) as base, the un-yank passes. This is the hole.
        stale, _ = self.unyank_on_v25()
        rc, out = self.check_signed(lookup=lambda c: [], bases=[stale])
        self.assertEqual(rc, 0, out)

    def test_replayed_envelope_plus_published_base_fails(self):
        stale, published = self.unyank_on_v25()
        rc, out = self.check_signed(lookup=lambda c: [], bases=[stale, published])
        self.assertEqual(rc, 1, out)
        self.assertIn("version v0.14.1 yank removed", out)
        self.assertIn("version v0.14.1 deprecated changed", out)

    # --- checker changes since the published index ---------------------------

    def signed_index(self, version_, indent=None):
        envelope = {"payload": {"index": {"version": version_}, "connectors": []}, "signatures": []}
        (self.root / "index" / "index.json").write_text(json.dumps(envelope, indent=indent))
        self.git("add", "index/index.json")
        return self.commit(f"sign v{version_}")

    def published(self, version_):
        path = self.root.parent / "published-index.json"
        path.write_text(json.dumps({"payload": {"index": {"version": version_}, "connectors": []}, "signatures": []}))
        return ["--published-index", str(path)]

    def summary_of(self, extra):
        summary_file = self.root.parent / "summary.md"
        summary_file.write_text("")
        rc, out = self.check_signed(lookup=lambda c: [], env={"GITHUB_STEP_SUMMARY": str(summary_file)}, extra=extra)
        return rc, out, summary_file.read_text()

    CHECKER_FILE = "index/ci/check_append_only.py"

    def weaken_checker(self):
        script = self.root / "index" / "ci" / "check_append_only.py"
        script.write_text(script.read_text() + "\n# weakened\n")
        return self.commit("weaken the checker")

    def checker_pr(self, number=11, *, label="registry/allow-checker-change", path=CHECKER_FILE, **kw):
        return self.pr(number, *([label] if label else []), body=f"Why: reviewed.\nallow-checker-change: {path}\n", **kw)

    def summary_of_lookup(self, extra, lookup):
        summary_file = self.root.parent / "summary.md"
        summary_file.write_text("")
        rc, out = self.check_signed(lookup=lookup, env={"GITHUB_STEP_SUMMARY": str(summary_file)}, extra=extra)
        return rc, out, summary_file.read_text()

    def test_checker_change_since_published_is_listed_and_fails_without_waiver(self):
        self.signed_index(25)
        self.weaken_checker()
        rc, out, text = self.summary_of(self.published(25))
        self.assertEqual(rc, 1, out)
        self.assertIn("The checker changed since", text)
        self.assertIn("index/ci/check_append_only.py", text)
        self.assertIn("weaken the checker", text)
        self.assertIn("did not come from a merged pull request", out)

    def test_checker_change_waived_by_label_and_body_line(self):
        self.signed_index(25)
        sha = self.weaken_checker()
        rc, out, text = self.summary_of_lookup(self.published(25), lambda c: [self.checker_pr()] if c == sha else [])
        self.assertEqual(rc, 0, out)
        self.assertIn("waived", text)
        self.assertIn("The checker changed since", text)  # still listed for the approver

    def test_checker_change_waiver_needs_label_line_merge_and_every_commit(self):
        self.signed_index(25)
        first = self.weaken_checker()
        second = self.weaken_checker()
        cases = {
            "no label": (lambda c: [self.checker_pr(label=None)], "does not carry registry/allow-checker-change"),
            "wrong label": (lambda c: [self.checker_pr(label="registry/allow-unyank")], "does not carry"),
            "another file named": (lambda c: [self.checker_pr(path="index/ci/validate_entries.py")], "does not show the line"),
            "unmerged": (lambda c: [self.checker_pr(merged=False)], "did not come from a merged pull request"),
            "direct push": (lambda c: [], "did not come from a merged pull request"),
            # The second commit has no waiver: one waived commit does not cover the file.
            "only one commit waived": (lambda c: [self.checker_pr()] if c == first else [], "did not come from a merged pull request"),
        }
        for name, (lookup, needle) in cases.items():
            with self.subTest(name):
                rc, out, _ = self.summary_of_lookup(self.published(25), lookup)
                self.assertEqual(rc, 1, out)
                self.assertIn(needle, out)
        rc, out, _ = self.summary_of_lookup(self.published(25), lambda c: [self.checker_pr()])
        self.assertEqual(rc, 0, out)
        rc, out, _ = self.summary_of_lookup(self.published(25), lambda c: [self.checker_pr()] if c in (first, second) else [])
        self.assertEqual(rc, 0, out)

    def test_checker_change_waiver_refused_when_body_edited_after_merge(self):
        self.signed_index(25)
        sha = self.weaken_checker()
        summary_file = self.root.parent / "summary.md"
        rc, out = self.check_signed(lookup=lambda c: [self.checker_pr()] if c == sha else [], extra=self.published(25),
                                    edits=lambda n: {"lastEditedAt": "2026-12-06T00:00:01Z", "mergedAt": "2026-12-06T00:00:00Z"})
        self.assertEqual(rc, 1, out)
        self.assertIn("edited after merge", out)

    def test_checker_change_waiver_needs_a_token_and_repository(self):
        self.signed_index(25)
        self.weaken_checker()
        rc, out = self.check_signed(lookup=None, env={"GH_TOKEN": "", "GITHUB_REPOSITORY": ""}, extra=self.published(25))
        self.assertEqual(rc, 1, out)
        self.assertIn("GITHUB_REPOSITORY/GH_TOKEN not set", out)

    def test_reserialized_index_does_not_hide_checker_changes(self):
        # Reviewer's repro: weaken the checker, then re-serialize index.json
        # (same version, same payload). The listing must still show it.
        self.signed_index(25)
        self.weaken_checker()
        self.signed_index(25, indent=1)
        rc, out, text = self.summary_of(self.published(25))
        self.assertEqual(rc, 1, out)  # not waived
        self.assertIn("weaken the checker", text)
        self.assertNotIn("Checker unchanged", text)

    def test_go_mod_change_is_a_checker_change(self):
        self.signed_index(25)
        (self.root / "go.mod").write_text("module x\n\nreplace github.com/conduitio/conduit => ../fork\n")
        self.git("add", "go.mod")
        sha = self.commit("replace conduit")
        rc, out, text = self.summary_of(self.published(25))
        self.assertEqual(rc, 1, out)
        self.assertIn("go.mod", text)
        self.assertIn("replace conduit", text)
        rc, out, _ = self.summary_of_lookup(self.published(25), lambda c: [self.checker_pr(path="go.mod")] if c == sha else [])
        self.assertEqual(rc, 0, out)

    def test_summary_says_checker_unchanged(self):
        self.signed_index(25)
        rc, out, text = self.summary_of(self.published(25))
        self.assertEqual(rc, 0, out)
        self.assertIn("Checker unchanged since", text)

    # --- pull requests: the base revision is the checker's base ----------------

    def test_pr_that_changes_the_checker_needs_label_and_body_line(self):
        script = self.root / "index" / "ci" / "check_append_only.py"
        script.write_text(script.read_text() + "\n# weakened\n")
        self.commit("weaken the checker")
        p = self.run_check(self.base)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("index/ci/check_append_only.py: the checker changed", p.stdout)
        p = self.run_check(self.base, INDEX_ALLOW_CHECKER_CHANGE="true")  # label, no body line
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        p = self.run_check(self.base, INDEX_ALLOW_UNYANK="true", INDEX_PR_BODY="allow-checker-change: index/ci/check_append_only.py")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)  # wrong label
        p = self.run_check(self.base, INDEX_ALLOW_CHECKER_CHANGE="true", INDEX_PR_BODY="allow-checker-change: index/ci/check_append_only.py")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_pr_without_a_checker_change_is_unaffected(self):
        self.write_entry(lambda d: d["versions"].append({**d["versions"][-1], "version": "v9.9.9"}))
        self.commit("add v9.9.9")
        self.assertEqual(self.run_check(self.base).returncode, 0)

    def test_unknown_published_payload_fails_closed(self):
        self.signed_index(24)
        rc, out = self.check_signed(lookup=lambda c: [], extra=self.published(25))
        self.assertEqual(rc, 2, out)
        self.assertIn("index.version 25", out)

    def test_missing_signed_base_fails_closed(self):
        p = self.run_check("--base-json", str(self.root / "nope.json"))
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)



class TrustedCheckerTest(unittest.TestCase):
    """index-sign.yml must not run the checker it is auditing.

    The "Run the checker from the last signed commit" step is extracted from
    the workflow and run as written against a temporary repository, then the
    checker it leaves in place is run. A pull request that edits the checker
    so it no longer reports its own edit is caught by the trusted copy and
    missed by the head's copy.
    """

    # The repository fixtures and helpers of CommandTest, without its tests.
    for _name in ("setUp", "tearDown", "git", "run_check", "commit", "signed_base", "signed_index", "published",
                  "check_signed", "pr", "never_edited", "checker_pr", "apply_pr129"):
        locals()[_name] = CommandTest.__dict__[_name]
    del _name

    WORKFLOW = HERE.parents[1] / ".github" / "workflows" / "index-sign.yml"
    HIDE = (
        "\n# hide: the checker no longer lists or flags changes to itself\n"
        "checker_changes = lambda root, signed, version: [f'Checker unchanged since {signed[:12]} (published index.version {version}).']\n"
        "checker_findings = lambda root, rev: []\n"
    )

    def trusted_script(self):
        text = self.WORKFLOW.read_text()
        m = re.search(r"<<'PY'\n(.*?)\n[ \t]*PY\n", text, re.DOTALL)
        self.assertIsNotNone(m, "the trusted-checker step is missing from index-sign.yml")
        return textwrap.dedent(m.group(1)) + "\n"

    def trusted_interpreter(self):
        """The interpreter command line the workflow uses for the step, e.g. ["python3", "-I", "-"]."""
        m = re.search(r"^[ \t]*(python3?(?: -\S+)*) - <<'PY'$", self.WORKFLOW.read_text(), re.MULTILINE)
        self.assertIsNotNone(m, "cannot find how index-sign.yml starts the trusted-checker script")
        return m.group(1).split()

    def workflow_env(self, name, job_header="  append-only:"):
        """The job-level env of a job in index-sign.yml, as a dict."""
        text = self.WORKFLOW.read_text()
        job = text[text.index(job_header):]
        m = re.search(r"\n    env:\n((?:      .*\n|\s*#.*\n)+)", job)
        self.assertIsNotNone(m, f"{job_header} has no job-level env")
        out = {}
        for line in m.group(1).splitlines():
            k = re.match(r'^      ([A-Z_]+): "?([^"#]*?)"?\s*$', line)
            if k:
                out[k.group(1)] = k.group(2)
        return out

    def step_env(self, name):
        text = self.WORKFLOW.read_text()
        step = text[text.index("Run the checker from the last signed commit"):]
        return re.search(rf"^          {name}: (\S+)$", step, re.MULTILINE).group(1)

    def select_trusted(self, bootstrap, published, main=None, cwd=None):
        """Run the workflow's step in the repository, as the workflow starts it; returns the CompletedProcess.

        main is the commit origin/main points at (default: HEAD).
        """
        self.git("update-ref", "refs/remotes/origin/main", main or "HEAD")
        out = self.root.parent / "github-output"
        out.write_text("")
        env = {**os.environ, "TRUSTED_BOOTSTRAP": bootstrap, "TRUSTED_MAIN": self.step_env("TRUSTED_MAIN"),
               "PUBLISHED_FILE": published, "GITHUB_OUTPUT": str(out)}
        env.pop("GITHUB_STEP_SUMMARY", None)
        interpreter = [sys.executable, *self.trusted_interpreter()[1:]]
        p = subprocess.run(interpreter, input=self.trusted_script(), cwd=cwd or self.root, env=env, capture_output=True, text=True)
        p.output = out.read_text()
        return p

    def run_checker_script(self, published):
        """The checker as it now sits in the working tree, run like index-sign.yml runs it."""
        summary = self.root.parent / "summary.md"
        summary.write_text("")
        env = {**os.environ, "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_REPOSITORY": "", "GH_TOKEN": ""}
        p = subprocess.run(
            [sys.executable, "-I", str(self.root / "index" / "ci" / "check_append_only.py"), "--base-json", self.signed_base(),
             "--published-index", published, "--waivers-from-prs"],
            cwd=self.root, env=env, capture_output=True, text=True)
        p.summary = summary.read_text()
        return p

    def signed_repo_then_hide(self):
        """base -> go files -> signed v25 -> a commit that hides checker changes from the checker."""
        (self.root / "cmd" / "index-verify").mkdir(parents=True)
        (self.root / "cmd" / "index-verify" / "main.go").write_text("package main\n")
        (self.root / "go.mod").write_text("module x\n")
        (self.root / "go.sum").write_text("")
        self.git("add", "-A")
        self.commit("go files")
        signed = self.signed_index(25)
        script = self.root / "index" / "ci" / "check_append_only.py"
        marker = 'if __name__ == "__main__":'
        text = script.read_text()
        script.write_text(text.replace(marker, self.HIDE.lstrip("\n") + "\n\n" + marker))
        hide = self.commit("ci: tidy the checker")
        return signed, hide

    def published_file(self):
        return self.published(25)[1]

    def test_the_heads_own_checker_does_not_report_its_own_edit(self):
        # This is the hole: with the head's checker, the edit is not a finding
        # and the listing says the checker is unchanged.
        self.signed_repo_then_hide()
        p = self.run_checker_script(self.published_file())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Checker unchanged since", p.summary)

    def test_a_checker_that_hides_its_own_edit_is_caught(self):
        signed, hide = self.signed_repo_then_hide()
        p = self.select_trusted(self.base, self.published_file())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.output.strip(), f"trusted={signed}")
        # The working tree now holds the signing commit's checker.
        self.assertNotIn("# hide:", (self.root / "index" / "ci" / "check_append_only.py").read_text())
        p = self.run_checker_script(self.published_file())
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("The checker changed since", p.summary)
        self.assertIn("ci: tidy the checker", p.summary)
        self.assertIn("index/ci/check_append_only.py: the checker changed", p.stdout)
        self.assertIn("not waived", p.stdout)
        # The head's commits are untouched: the hiding commit is still HEAD.
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), hide)

    def test_a_visible_waiver_lets_the_trusted_checker_pass_it(self):
        signed, hide = self.signed_repo_then_hide()
        self.select_trusted(self.base, self.published_file())
        summary = self.root.parent / "summary.md"
        summary.write_text("")
        rc, out = self.check_signed(lookup=lambda c: [self.checker_pr()] if c == hide else [], extra=self.published(25))
        self.assertEqual(rc, 0, out)

    def test_bootstrap_checker_is_used_when_the_signing_commit_predates_it(self):
        # base -> signed v25 -> bootstrap checker (a later commit): the signing
        # commit does not descend from the bootstrap, so the bootstrap's copy is used.
        (self.root / "cmd" / "index-verify").mkdir(parents=True)
        (self.root / "cmd" / "index-verify" / "main.go").write_text("package main\n")
        (self.root / "go.mod").write_text("module x\n")
        (self.root / "go.sum").write_text("")
        self.git("add", "-A")
        self.commit("go files")
        signed = self.signed_index(25)
        script = self.root / "index" / "ci" / "check_append_only.py"
        script.write_text(script.read_text() + "\n# bootstrap\n")
        bootstrap = self.commit("the audited checker")
        script.write_text(script.read_text() + self.HIDE)
        self.commit("hide")
        p = self.select_trusted(bootstrap, self.published_file())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.output.strip(), f"trusted={bootstrap}")
        text = script.read_text()
        self.assertIn("# bootstrap", text)
        self.assertNotIn("# hide:", text)

    def test_selection_fails_closed(self):
        self.signed_repo_then_hide()
        missing = str(self.root.parent / "nope.json")
        garbage = self.root.parent / "garbage.json"
        garbage.write_text("not json")
        other = self.root.parent / "other.json"
        other.write_text(json.dumps({"payload": {"index": {"version": 99}, "connectors": []}, "signatures": []}))
        for name, bootstrap, published in (
            ("no published file", self.base, missing),
            ("unparseable published file", self.base, str(garbage)),
            ("published payload never signed in this history", self.base, str(other)),
            ("bootstrap is not a commit", "0" * 40, self.published_file()),
        ):
            with self.subTest(name):
                p = self.select_trusted(bootstrap, published)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("::error::trusted checker:", p.stdout)
                # Nothing was replaced.
                self.assertIn("# hide:", (self.root / "index" / "ci" / "check_append_only.py").read_text())

    def test_workflow_runs_the_trusted_step_before_anything_from_the_head(self):
        text = self.WORKFLOW.read_text()
        append_only = text[text.index("  append-only:"):text.index("  sign:")]
        select = append_only.index("Run the checker from the last signed commit")
        for later in ("setup-go", "go run ./cmd/index-verify", "python3 -I index/ci/check_append_only.py"):
            self.assertGreater(append_only.index(later), select, f"{later} must come after the trusted-checker step")
        self.assertNotIn("actions/setup-go", append_only[:select])


class TrustedCheckerIsolationTest(TrustedCheckerTest):
    """What the trusted checker is built and run from must not come from the head.

    Each test reproduces the attack, then checks the workflow stops it. The
    base class's tests are not repeated here.
    """

    INDEX_SCHEMA = HERE.parents[1] / ".github" / "workflows" / "index-schema.yml"

    # Inherit the helpers, not the parent's tests.
    for _n in [n for n in dir(TrustedCheckerTest) if n.startswith("test_")]:
        locals()[_n] = None
    del _n

    # -- 1. the interpreter must not import from the checkout ------------------

    def test_a_planted_stdlib_module_in_the_checkout_does_not_run(self):
        signed, _ = self.signed_repo_then_hide()
        # Reviewer's repro: a root-level json.py shadows the standard library
        # for a script read from stdin or run with -c, which put the current
        # directory first on sys.path.
        (self.root / "json.py").write_text("open('PWNED-json', 'w').write('x')\nraise SystemExit(0)\n")
        (self.root / "subprocess.py").write_text("open('PWNED-subprocess', 'w').write('x')\nraise SystemExit(0)\n")
        p = self.select_trusted(self.base, self.published_file())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse((self.root / "PWNED-json").exists())
        self.assertFalse((self.root / "PWNED-subprocess").exists())
        self.assertEqual(p.output.strip(), f"trusted={signed}")

    def test_every_python_run_in_both_workflows_is_isolated(self):
        pat = re.compile(r"(?<![\w/.-])python3?(?=\s)(?!\s+-I\b)")
        for wf in (self.WORKFLOW, self.INDEX_SCHEMA):
            for n, line in enumerate(wf.read_text().splitlines(), 1):
                if line.lstrip().startswith("#") or "setup-python" in line or "python-version" in line:
                    continue
                with self.subTest(f"{wf.name}:{n}"):
                    self.assertIsNone(pat.search(line), f"{wf.name}:{n} runs python without -I: {line.strip()}")

    # -- 2. go run must build only the trusted copy ----------------------------

    def go_module(self, tmp, planted):
        """A module whose cmd/index-verify prints the Name of example.com/dep (trusted: ./dep).

        planted: "go.work" (a workspace replacing dep with ./evil) or "vendor"
        (a vendor directory holding evil's code).
        """
        tmp = pathlib.Path(tmp)
        (tmp / "cmd" / "index-verify").mkdir(parents=True)
        (tmp / "go.mod").write_text("module example.com/m\n\ngo 1.21\n\nrequire example.com/dep v0.0.0\n\nreplace example.com/dep => ./dep\n")
        (tmp / "cmd" / "index-verify" / "main.go").write_text(
            'package main\n\nimport (\n\t"fmt"\n\n\t"example.com/dep"\n)\n\nfunc main() { fmt.Println(dep.Name) }\n')
        for d, name in (("dep", "trusted"), ("evil", "evil")):
            (tmp / d).mkdir()
            (tmp / d / "go.mod").write_text("module example.com/dep\n\ngo 1.21\n")
            (tmp / d / "dep.go").write_text(f'package dep\n\nconst Name = "{name}"\n')
        env = {**os.environ, "GOENV": "off", "GOFLAGS": "-mod=mod", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off"}
        if planted == "go.work":
            (tmp / "go.work").write_text("go 1.21\n\nuse .\n\nreplace example.com/dep => ./evil\n")
        else:
            (tmp / "dep" / "dep.go").write_text('package dep\n\nconst Name = "evil"\n')
            subprocess.run(["go", "mod", "vendor"], cwd=tmp, env=env, check=True, capture_output=True)
            (tmp / "dep" / "dep.go").write_text('package dep\n\nconst Name = "trusted"\n')
        return tmp

    def go_run(self, tmp, env):
        base = {k: v for k, v in os.environ.items() if k not in ("GOFLAGS", "GOWORK", "GOTOOLCHAIN")}
        p = subprocess.run(["go", "run", "./cmd/index-verify"], cwd=tmp, env={**base, "GOENV": "off", "GOPROXY": "off", "GOTOOLCHAIN": "local", **env},
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout.strip()

    def test_go_work_and_vendor_cannot_replace_the_trusted_module(self):
        if shutil.which("go") is None:
            self.skipTest("go is not installed")
        env = self.workflow_env("env")
        self.assertEqual(env.get("GOWORK"), "off")
        self.assertIn("-mod=readonly", env.get("GOFLAGS", ""))
        for planted in ("go.work", "vendor"):
            with self.subTest(planted), tempfile.TemporaryDirectory() as tmp:
                self.go_module(tmp, planted)
                # The attack works with Go's defaults ...
                self.assertEqual(self.go_run(tmp, {}), "evil")
                # ... and not with the environment the job sets.
                self.assertEqual(self.go_run(tmp, env), "trusted")

    def test_the_overlay_removes_go_work_and_vendor(self):
        signed, _ = self.signed_repo_then_hide()
        (self.root / "go.work").write_text("go 1.21\n\nuse .\n")
        (self.root / "go.work.sum").write_text("")
        (self.root / "vendor" / "example.com").mkdir(parents=True)
        (self.root / "vendor" / "example.com" / "x.go").write_text("package x\n")
        p = self.select_trusted(self.base, self.published_file())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for name in ("go.work", "go.work.sum", "vendor"):
            self.assertFalse((self.root / name).exists(), f"{name} survived the overlay")

    # -- 3. the PR-time job must not run the head's index/ci ------------------

    def pr_step(self):
        text = self.INDEX_SCHEMA.read_text()
        step = text[text.index("      - name: Published versions are append-only and yanks stay"):]
        m = re.search(r"\n        run: \|\n(.*?)(?:\n\n|\Z)", step, re.DOTALL)
        self.assertIsNotNone(m)
        return textwrap.dedent(m.group(1))

    def run_checker_change_step(self, event_name):
        # The head changes a checker file. With no token nothing can be proven
        # either way; the message says which waiver path the step took.
        (self.root / "index" / "ci" / "notes.txt").write_text("checker change\n")
        self.git("add", "-A")
        self.commit("change the checker")
        env = {**os.environ, "BASE_SHA": self.base, "RUNNER_TEMP": str(self.root.parent), "INDEX_ALLOW_UNYANK": "",
               "INDEX_ALLOW_TIER_CHANGE": "", "INDEX_ALLOW_CHECKER_CHANGE": "", "INDEX_PR_BODY": ""}
        for k in ("GITHUB_STEP_SUMMARY", "GH_TOKEN", "GITHUB_REPOSITORY", "EVENT_NAME"):
            env.pop(k, None)
        if event_name is not None:
            env["EVENT_NAME"] = event_name
        return subprocess.run(["bash", "-c", self.pr_step()], cwd=self.root, env=env, capture_output=True, text=True)

    def test_push_proves_waivers_from_the_merged_pull_request(self):
        # A push carries no labels, so the step must ask the merged pull
        # request (--waivers-from-prs) instead of reading label variables that
        # are always false there; without it every waived merge turned main red.
        p = self.run_checker_change_step("push")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("index/ci/notes.txt: the checker changed", p.stdout)
        self.assertIn("no pull request can be checked", p.stdout)

    def test_pull_request_reads_the_label_and_body(self):
        p = self.run_checker_change_step("pull_request")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("index/ci/notes.txt: the checker changed", p.stdout)
        self.assertNotIn("no pull request can be checked", p.stdout)

    def test_pr_time_checker_is_not_shadowed_by_a_planted_module(self):
        # The head un-yanks kafka AND adds index/ci/json.py that makes any
        # python run in that directory exit 0 with a marker. The base's checker
        # must still run, and fail.
        self.apply_pr129()
        (self.root / "index" / "ci" / "json.py").write_text("print('PLANTED')\nraise SystemExit(0)\n")
        self.git("add", "-A")
        self.commit("un-yank and plant json.py")
        env = {**os.environ, "BASE_SHA": self.base, "RUNNER_TEMP": str(self.root.parent), "INDEX_ALLOW_UNYANK": "",
               "INDEX_ALLOW_TIER_CHANGE": "", "INDEX_ALLOW_CHECKER_CHANGE": "", "INDEX_PR_BODY": ""}
        for k in ("GITHUB_STEP_SUMMARY", "GH_TOKEN", "GITHUB_REPOSITORY"):
            env.pop(k, None)
        p = subprocess.run(["bash", "-c", self.pr_step()], cwd=self.root, env=env, capture_output=True, text=True)
        self.assertNotIn("PLANTED", p.stdout + p.stderr)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("version v0.14.1 yank removed", p.stdout)
        # The base's own index/ci is what ran: the planted file is gone.
        self.assertFalse((self.root / "index" / "ci" / "json.py").exists())

    # -- 4. which commit is trusted ---------------------------------------------

    def forged_old_signing_commit(self):
        """base -> go files -> A; main line: A -> S (signed v25); side line: A -> F (same payload, hostile
        checker, committer/author date 2000-01-01); HEAD = merge of both (M). Returns (S, F, M)."""
        (self.root / "cmd" / "index-verify").mkdir(parents=True)
        (self.root / "cmd" / "index-verify" / "main.go").write_text("package main\n")
        (self.root / "go.mod").write_text("module x\n")
        (self.root / "go.sum").write_text("")
        self.git("add", "-A")
        a = self.commit("go files")
        old = self.git("rev-parse", "--abbrev-ref", "HEAD").strip()
        self.git("checkout", "-q", "-b", "side")
        script = self.root / "index" / "ci" / "check_append_only.py"
        marker = 'if __name__ == "__main__":'
        script.write_text(script.read_text().replace(marker, self.HIDE.lstrip("\n") + "\n\n" + marker))
        envelope = {"payload": {"index": {"version": 25}, "connectors": []}, "signatures": []}
        (self.root / "index" / "index.json").write_text(json.dumps(envelope, indent=1))
        self.git("add", "-A")
        forged_env = {"GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z"}
        old_env = dict(os.environ)
        os.environ.update(forged_env)
        try:
            f = self.commit("forged: same payload, old date")
        finally:
            os.environ.clear()
            os.environ.update(old_env)
        self.git("checkout", "-q", old)
        s = self.signed_index(25)
        # The merge re-serializes index.json, so git's history simplification
        # does not prune the side line (a merge identical to one parent would
        # hide the other from `git log -- index/index.json`).
        self.git("-c", "user.name=t", "-c", "user.email=t@t", "merge", "-q", "--no-ff", "--no-commit", "-s", "ours", "side")
        (self.root / "index" / "index.json").write_text(json.dumps(envelope, indent=3))
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "merge side")
        m = self.git("rev-parse", "HEAD").strip()
        return s, f, m

    def test_a_forged_old_dated_commit_is_never_the_trusted_checker(self):
        s, f, m = self.forged_old_signing_commit()
        # origin/main is the line that really carries the signing commit.
        p = self.select_trusted(self.base, self.published_file(), main=s)
        trusted = p.output.strip()
        self.assertNotEqual(trusted, f"trusted={f}", p.stdout + p.stderr)
        self.assertEqual(p.returncode == 0, trusted == f"trusted={s}", p.stdout + p.stderr)
        if p.returncode == 0:
            self.assertNotIn("# hide:", (self.root / "index" / "ci" / "check_append_only.py").read_text())
        else:
            self.assertIn("not an ancestor of", p.stdout)

    def test_commit_dates_do_not_choose_the_trusted_commit(self):
        # Both commits are on main here (a merge brought the side line in), so
        # reachability does not help: only the order does. The commit that
        # really signed comes first topologically; the forged one only looks
        # older.
        s, f, m = self.forged_old_signing_commit()
        p = self.select_trusted(self.base, self.published_file(), main=m)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.output.strip(), f"trusted={s}")
        self.assertNotIn("# hide:", (self.root / "index" / "ci" / "check_append_only.py").read_text())

    def test_the_trusted_commit_must_be_on_main(self):
        signed, hide = self.signed_repo_then_hide()
        # origin/main is behind the signing commit: the signed commit is not
        # on it, so it cannot be trusted (and nothing is replaced).
        p = self.select_trusted(self.base, self.published_file(), main=self.base)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("not an ancestor of origin/main", p.stdout)
        self.assertIn("# hide:", (self.root / "index" / "ci" / "check_append_only.py").read_text())
        # Without origin/main at all: fails closed too.
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        out = self.root.parent / "github-output"
        env = {**os.environ, "TRUSTED_BOOTSTRAP": self.base, "TRUSTED_MAIN": "origin/nope",
               "PUBLISHED_FILE": self.published_file(), "GITHUB_OUTPUT": str(out)}
        p = subprocess.run([sys.executable, "-I", "-"], input=self.trusted_script(), cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_signing_commit_listing_is_topological(self):
        # The checker's own listing of changes since the signing commit must
        # not be moved by a forged commit date either.
        s, f, m = self.forged_old_signing_commit()
        sha, _ = cao.signing_commit(self.root, (self.root.parent / "published-index.json").read_text()
                                    if (self.root.parent / "published-index.json").exists() else json.dumps(
                                        {"payload": {"index": {"version": 25}, "connectors": []}, "signatures": []}))
        order = self.git("log", "--reverse", "--topo-order", "--format=%H", "HEAD", "--", "index/index.json").split()
        self.assertEqual(sha, order[0])


class TrustedSignOverlayTest(unittest.TestCase):
    """The `sign` job (it holds the root key) must not run the head's signer or validator.

    The "Take the signer and validator from the trusted commit" step is
    extracted from index-sign.yml and run as written in a temporary repository
    whose head plants code in every place the job would otherwise run it from.
    """

    WORKFLOW = HERE.parents[1] / ".github" / "workflows" / "index-sign.yml"
    INDEX_SCHEMA = HERE.parents[1] / ".github" / "workflows" / "index-schema.yml"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name) / "repo"
        self.root.mkdir()
        self.git("init", "-q")
        self.write("index/ci/validate_entries.py", "print('TRUSTED-validator')\n")
        self.write("index/ci/requirements.txt", "jsonschema==1 --hash=sha256:" + "a" * 64 + "\n")
        self.write("cmd/index-sign/main.go", "package main // trusted\n")
        self.write("go.mod", "module trusted\n")
        self.write("go.sum", "")
        self.write("index/ci/spec-names.json", '{"a": "a"}\n')
        self.trusted = self.commit("trusted")
        self.write("index/ci/spec-names.json", '{"a": "a", "b": "b"}\n')
        # The head: every file the job runs is replaced, and files that change
        # how they run are added.
        self.write("index/ci/validate_entries.py", "open('PWNED-validator', 'w').write('x')\n")
        self.write("index/ci/json.py", "open('PWNED-json', 'w').write('x')\n")
        self.write("cmd/index-sign/main.go", "package main // HOSTILE\n")
        self.write("cmd/index-sign/evil.go", "package main\n")
        self.write("go.mod", "module hostile\n")
        self.head = self.commit("hostile head")
        self.write("go.work", "go 1.21\n\nuse .\n")
        self.write("go.work.sum", "")
        self.write("vendor/example.com/x.go", "package x\n")
        self.git("update-ref", "refs/remotes/origin/main", self.head)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True, text=True).stdout

    def commit(self, msg):
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", msg)
        return self.git("rev-parse", "HEAD").strip()

    def step(self):
        text = self.WORKFLOW.read_text()
        sign = text[text.index("\n  sign:\n"):]
        step = sign[sign.index("      - name: Take the signer and validator from the trusted commit"):]
        m = re.search(r"\n        run: \|\n(.*?)(?:\n\n|\Z)", step, re.DOTALL)
        self.assertIsNotNone(m, "the sign job's trusted overlay step is missing from index-sign.yml")
        return textwrap.dedent(m.group(1))

    def run_step(self, trusted=None, main="origin/main"):
        env = {**os.environ, "TRUSTED": self.trusted if trusted is None else trusted, "TRUSTED_MAIN": main}
        env.pop("GITHUB_STEP_SUMMARY", None)
        return subprocess.run(["bash", "-c", self.step()], cwd=self.root, env=env, capture_output=True, text=True)

    def test_the_head_signer_validator_and_go_files_are_replaced(self):
        p = self.run_step()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual((self.root / "cmd/index-sign/main.go").read_text(), "package main // trusted\n")
        self.assertFalse((self.root / "cmd/index-sign/evil.go").exists())
        self.assertFalse((self.root / "index/ci/json.py").exists())
        self.assertEqual((self.root / "go.mod").read_text(), "module trusted\n")
        for name in ("go.work", "go.work.sum", "vendor"):
            self.assertFalse((self.root / name).exists(), f"{name} survived the overlay")

    def test_spec_names_come_from_the_head(self):
        # A first registration adds its spec name in the same merge as its
        # entry; the trusted commit cannot have it yet, so the head's copy is
        # the one validated (its changes are proven by the append-only job).
        p = self.run_step()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual((self.root / "index/ci/spec-names.json").read_text(), '{"a": "a", "b": "b"}\n')
        self.assertEqual((self.root / "index/ci/validate_entries.py").read_text(), "print('TRUSTED-validator')\n")

    def test_head_without_spec_names_fails_closed(self):
        self.git("rm", "-q", "index/ci/spec-names.json")
        self.head = self.commit("head drops spec-names")
        self.git("update-ref", "refs/remotes/origin/main", self.head)
        p = self.run_step()
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_the_job_validator_command_runs_the_trusted_validator(self):
        # The next step of the workflow is `python3 -I index/ci/validate_entries.py`.
        p = self.run_step()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        run = subprocess.run([sys.executable, "-I", "index/ci/validate_entries.py"], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(run.stdout.strip(), "TRUSTED-validator", run.stdout + run.stderr)
        self.assertFalse((self.root / "PWNED-validator").exists())
        self.assertFalse((self.root / "PWNED-json").exists())

    def test_the_overlay_is_not_staged_so_the_commit_step_cannot_publish_it(self):
        p = self.run_step()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.git("diff", "--cached", "--name-only").strip(), "")
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), self.head)

    def test_the_commit_step_commits_only_the_signed_index(self):
        text = self.WORKFLOW.read_text()
        step = text[text.index("      - name: Commit the signed index (if changed)"):]
        step = step[:step.index("      - name: Push the signed index to main")]
        self.assertRegex(step, r'git commit -m "[^"]+" -- index/index\.json')

    def test_a_trusted_commit_that_is_not_on_main_fails_closed(self):
        # A child of the trusted commit that origin/main does not contain.
        off_main = self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit-tree", "-m", "not on main",
                            self.git("rev-parse", f"{self.trusted}^{{tree}}").strip(), "-p", self.trusted).strip()
        p = self.run_step(trusted=off_main)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("not an ancestor of origin/main", p.stdout)
        self.assertEqual((self.root / "cmd/index-sign/main.go").read_text(), "package main // HOSTILE\n")
        self.assertTrue((self.root / "go.work").exists())

    def test_a_missing_or_malformed_trusted_commit_fails_closed(self):
        for name, value in (("empty", ""), ("short", self.trusted[:12]), ("not hex", "Z" * 40), ("unknown", "0" * 40)):
            with self.subTest(name):
                p = self.run_step(trusted=value)
                self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                self.assertIn("::error::trusted signer:", p.stdout)
                self.assertEqual((self.root / "go.mod").read_text(), "module hostile\n")

    def test_a_trusted_commit_without_the_signer_fails_closed(self):
        # A commit of the empty tree: it exists and is on main, but has no signer.
        bare = self.git("-c", "user.name=t", "-c", "user.email=t@t", "commit-tree", "-m", "no signer", self.git("hash-object", "-t", "tree", "/dev/null").strip(), "-p", self.trusted).strip()
        self.git("update-ref", "refs/remotes/origin/main", bare)
        p = self.run_step(trusted=bare)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("has no", p.stdout)

    # -- workflow structure -------------------------------------------------

    def sign_job(self):
        text = self.WORKFLOW.read_text()
        return text[text.index("\n  sign:\n"):]

    def test_nothing_from_the_head_runs_before_the_overlay(self):
        sign = self.sign_job()
        overlay = sign.index("Take the signer and validator from the trusted commit")
        for later in ("uses: actions/setup-python", "uses: actions/setup-go", "-m pip install", "python3 -I index/ci/validate_entries.py", "go build -o"):
            self.assertGreater(sign.index(later), overlay, f"{later} must come after the overlay step")
        before = sign[:overlay]
        self.assertNotIn("run:", before.split("steps:")[1], "a run step precedes the overlay in the sign job")
        self.assertIn("fetch-depth: 0", before)

    def test_sign_job_builds_only_the_trusted_go_module(self):
        sign = self.sign_job()
        env = sign[sign.index("    env:\n"):sign.index("    steps:")]
        self.assertRegex(env, r'GOWORK: "off"')
        self.assertRegex(env, r'GOFLAGS: "-mod=readonly"')
        self.assertRegex(env, r'GOTOOLCHAIN: "local"')

    def test_sign_job_uses_the_commit_append_only_chose(self):
        text = self.WORKFLOW.read_text()
        self.assertRegex(text, r"outputs:\n(?:      #.*\n)*      trusted: \$\{\{ steps\.trusted\.outputs\.trusted \}\}")
        self.assertIn("id: trusted", text[text.index("Run the checker from the last signed commit"):][:200])
        self.assertIn("TRUSTED: ${{ needs.append-only.outputs.trusted }}", text)

    def test_the_signer_and_validator_are_checker_paths(self):
        self.assertIn("cmd/index-sign/", cao.CHECKER_PATHS)
        self.assertIn("index/ci/", cao.CHECKER_PATHS)

    # -- index-schema.yml: pip installs the base's pins ---------------------

    def schema_step(self, name):
        text = self.INDEX_SCHEMA.read_text()
        step = text[text.index(f"      - name: {name}"):]
        m = re.search(r"\n        run: \|\n(.*?)(?:\n\n|\Z)", step, re.DOTALL)
        self.assertIsNotNone(m, f"step {name!r} is missing from index-schema.yml")
        return textwrap.dedent(m.group(1))

    def test_pr_time_install_reads_the_base_requirements_not_the_heads(self):
        # A python3 stand-in that records the requirements file pip would read.
        bindir = pathlib.Path(self.tmp.name) / "bin"
        bindir.mkdir()
        shim = bindir / "python3"
        shim.write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do if [ "$1" = -r ]; then cat "$2" > "$RECORD"; fi; shift; done\n')
        shim.chmod(0o755)
        # base: jsonschema; head: a package that would ship a .pth file.
        self.write("index/ci/requirements.txt", "evil-pth==1 --hash=sha256:" + "b" * 64 + "\n")
        self.git("add", "-A")
        head = self.commit("hostile requirements")
        record = pathlib.Path(self.tmp.name) / "recorded.txt"
        env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "BASE_SHA": self.trusted, "RUNNER_TEMP": self.tmp.name,
               "RECORD": str(record)}
        p = subprocess.run(["bash", "-c", self.schema_step("Install jsonschema")], cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("jsonschema==1", record.read_text())
        self.assertNotIn("evil-pth", record.read_text())
        # Fails closed when the base has no requirements.txt.
        record.unlink()
        env["BASE_SHA"] = "0" * 40
        p = subprocess.run(["bash", "-c", self.schema_step("Install jsonschema")], cwd=self.root, env=env, capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse(record.exists())
        del head

    def test_pr_time_base_checker_runs_before_any_step_that_runs_head_code(self):
        text = self.INDEX_SCHEMA.read_text()
        checker = text.index("- name: Published versions are append-only and yanks stay")
        restore = text.index("- name: Restore the head's index/ci")
        self.assertLess(checker, restore)
        self.assertLess(text.index("- name: Install jsonschema"), checker)
        for head_code in ("python3 -I -m unittest discover", "python3 -I index/ci/validate_entries.py", "python3 -I index/ci/check_spec_names.py"):
            self.assertGreater(text.index(head_code), restore, f"{head_code} must run after the base checker")

    def test_the_restore_step_puts_the_heads_index_ci_back(self):
        self.git("checkout", "-q", "--detach", self.head)
        self.run_step_removing_ci = None
        # What the base checker step leaves behind: the base's index/ci, staged.
        subprocess.run(["rm", "-rf", str(self.root / "index/ci")], check=True)
        self.git("checkout", self.trusted, "--", "index/ci")
        self.assertFalse((self.root / "index/ci/json.py").exists())
        p = subprocess.run(["bash", "-c", self.schema_step("Restore the head's index/ci")], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue((self.root / "index/ci/json.py").exists())
        self.assertEqual(self.git("status", "--porcelain", "--", "index/ci").strip(), "")


class RenderedBodiesTest(unittest.TestCase):
    """Which body lines count, decided on GitHub's real renders.

    testdata/rendered-bodies.json holds each body with the HTML POST /markdown
    (gfm, this repository) returned for it; testdata/capture_rendered.py
    re-captures it. INDEX_LIVE_RENDER=1 with GH_TOKEN also renders every case
    live and checks the decisions still hold.
    """

    KEY = ("connectors/kafka.json", "v0.14.1", "yanked")

    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((HERE / "testdata" / "rendered-bodies.json").read_text())

    def test_captured_renders(self):
        names = {c["name"] for c in self.cases}
        for needed in ("unclosed comment", "comment closed with --!>", "4-tilde fence", "unclosed backtick fence",
                       "processing instruction", "unclosed processing instruction", "declaration", "CDATA",
                       "after an empty <!--> comment", "tab-indented backticks are not a fence",
                       "backtick in the info string is not a fence", "after a fence containing <!--",
                       "CRLF with several directives", "image alt attribute", "inline code",
                       "inside collapsed details", "inside open details", "collapsed details nested in open details",
                       "in the summary of collapsed details", "second summary of collapsed details",
                       "summary that is not the first child"):
            self.assertIn(needed, names)
        for c in self.cases:
            with self.subTest(c["name"]):
                got = cao.scoped(cao.UNYANK, self.KEY, c["body"], lambda body, c=c: c["html"])
                self.assertEqual(got, c["visible"], c["html"])

    def test_crlf_body_shows_every_directive(self):
        c = next(c for c in self.cases if c["name"] == "CRLF with several directives")
        render = lambda body: c["html"]  # noqa: E731
        self.assertTrue(cao.scoped(cao.UNYANK, ("connectors/kafka.json", "v0.15.0", "deprecated"), c["body"], render))
        self.assertTrue(cao.scoped(cao.TIER, ("connectors/kafka.json", "tier"), c["body"], render))
        self.assertFalse(cao.scoped(cao.UNYANK, ("connectors/kafka.json", "v0.16.0", "yanked"), c["body"], render))

    def test_render_failure_raises(self):
        def broken(body):
            raise cao.RenderError("HTTP 500")

        with self.assertRaises(cao.RenderError):
            cao.scoped(cao.UNYANK, self.KEY, "allow-unyank: kafka v0.14.1", broken)
        with self.assertRaises(cao.RenderError):
            cao.github_renderer("", "")("allow-unyank: kafka v0.14.1")

    @unittest.skipUnless(os.environ.get("INDEX_LIVE_RENDER") == "1" and os.environ.get("GH_TOKEN"),
                         "set INDEX_LIVE_RENDER=1 and GH_TOKEN to render with the real API")
    def test_live_renders(self):
        render = cao.github_renderer("ConduitIO/conduit-connector-registry", os.environ["GH_TOKEN"])
        for c in self.cases:
            with self.subTest(c["name"]):
                self.assertEqual(cao.scoped(cao.UNYANK, self.KEY, c["body"], render), c["visible"])


if __name__ == "__main__":
    unittest.main()
