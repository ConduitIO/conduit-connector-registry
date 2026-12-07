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
import shutil
import subprocess
import sys
import tempfile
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

    def weaken_checker(self):
        script = self.root / "index" / "ci" / "check_append_only.py"
        script.write_text(script.read_text() + "\n# weakened\n")
        self.commit("weaken the checker")

    def test_summary_lists_checker_changes_since_published(self):
        self.signed_index(25)
        self.weaken_checker()
        rc, out, text = self.summary_of(self.published(25))
        self.assertEqual(rc, 0, out)
        self.assertIn("The checker changed since", text)
        self.assertIn("index/ci/check_append_only.py", text)
        self.assertIn("weaken the checker", text)

    def test_reserialized_index_does_not_hide_checker_changes(self):
        # Reviewer's repro: weaken the checker, then re-serialize index.json
        # (same version, same payload). The listing must still show it.
        self.signed_index(25)
        self.weaken_checker()
        self.signed_index(25, indent=1)
        rc, out, text = self.summary_of(self.published(25))
        self.assertEqual(rc, 0, out)
        self.assertIn("weaken the checker", text)
        self.assertNotIn("Checker unchanged", text)

    def test_go_mod_change_is_listed(self):
        self.signed_index(25)
        (self.root / "go.mod").write_text("module x\n\nreplace github.com/conduitio/conduit => ../fork\n")
        self.git("add", "go.mod")
        self.commit("replace conduit")
        rc, out, text = self.summary_of(self.published(25))
        self.assertIn("go.mod", text)
        self.assertIn("replace conduit", text)

    def test_summary_says_checker_unchanged(self):
        self.signed_index(25)
        rc, out, text = self.summary_of(self.published(25))
        self.assertEqual(rc, 0, out)
        self.assertIn("Checker unchanged since", text)

    def test_unknown_published_payload_fails_closed(self):
        self.signed_index(24)
        rc, out = self.check_signed(lookup=lambda c: [], extra=self.published(25))
        self.assertEqual(rc, 2, out)
        self.assertIn("index.version 25", out)

    def test_missing_signed_base_fails_closed(self):
        p = self.run_check("--base-json", str(self.root / "nope.json"))
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)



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
