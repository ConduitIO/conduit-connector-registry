#!/usr/bin/env python3
r"""Refuse a change that removes a published version or weakens a yank.

Entries in index/connectors/*.json and index/processors/*.json are append-only
once published (index-schema.json, the `versions` descriptions). A pull request
opened by connector-publish-action for kafka v0.20.1 (registry #129) rebuilt
kafka.json and, on the way, deleted the `yanked` object and reset `deprecated`
to false on the six versions #128 had yanked for a SEV-0 data-loss bug. Every
other check was green. This script compares the entry files with a base
revision and reports three kinds of finding.

Always fatal, no label waives them:
- an entry (base or head) lists the same `version` twice. Nothing else rejects
  this: validate_entries.py checks unique entry names, not unique versions,
  and JSON Schema cannot express uniqueness by one property. A resolver that
  takes the first match would install an un-yanked copy placed before the
  yanked original, and a check keyed on the last one would not see it.

Un-yank findings, waived by the `registry/allow-unyank` label
(INDEX_ALLOW_UNYANK=true):
- an entry file, or a version the base lists, is removed;
- a version's yank is removed or made invalid: in the head `yanked` must still
  be an object with a non-empty `reason` (null, {}, false or a blank reason
  count as removed);
- `deprecated` turns from true into anything else (absent means false);
- an entry's `revocation` is removed.

Tier findings, waived by the `registry/allow-tier-change` label
(INDEX_ALLOW_TIER_CHANGE=true):
- a top-level `tier` the base has is removed or changed. The publish Action
  dropped `tier: certified` from s3, postgres, mysql and kafka this way
  (#81, #84, #85, #88). Adding a tier is allowed.

Checker findings, waived by the `registry/allow-checker-change` label
(INDEX_ALLOW_CHECKER_CHANGE=true):
- a file in CHECKER_PATHS differs from the base (index/ci, cmd/index-verify,
  cmd/index-sign, index-sign.yml, index-schema.yml, go.mod, go.sum). The check that sees this
  must be the base's copy, not the head's, or the edit could remove the
  finding: the workflows run the base copy against the head's data.

Editing `yanked.reason`/`yankedAt` is allowed; so are adding a yank, a
deprecation, a revocation and new versions. A label waives only the items the
pull request body names, one line each: `allow-unyank: <name> <version>`
(`allow-unyank: <name> *` for a removed entry file or revocation) and
`allow-tier-change: <name>`, where <name> is the connector name or
processors/<name>, and `allow-checker-change: <path>` for each changed checker
file (the repository path, such as index/ci/check_append_only.py). A line counts only if GitHub's rendering shows it as a
whole visible text line outside code: comments, HTML blocks, fences, inline
code, attributes and the content of a collapsed <details> (other than its
first summary) do not count. At signing time a PR whose body was edited after
merge waives nothing. At PR time the body is rendered with POST /markdown
(gfm); at signing time the merged PR's own body_html is used. If there is no
rendering (no token, API error, no body_html) no waiver counts. Waived findings are printed
as warnings. When the base cannot be read the check fails: it cannot tell
whether the change is safe, so it does not guess.

Usage:
  check_append_only.py <base-git-revision>
      Pull requests (index-schema.yml): the base is the PR's base branch, the
      labels arrive as INDEX_ALLOW_UNYANK / INDEX_ALLOW_TIER_CHANGE and the body
      as INDEX_PR_BODY.
  check_append_only.py --base-json <file> [--base-json <file>...]
                       [--published-index <file>] --waivers-from-prs
      Before signing (index-sign.yml): each <file> is written by
      cmd/index-verify, which verifies a root signature with index.Verify and
      the pinned root key and emits the signed payload's entries: one for
      index/index.json and one for the published index, which index-verify
      requires to be no newer than the local one (so a pushed-back older
      envelope cannot become the base). The change must be append-only against
      every base. --published-index <file> (the verified published envelope)
      lists in the summary every change to the checker (CHECKER_PATHS) since
      the oldest commit whose index/index.json has that payload, makes each
      changed file a finding (waived like any other, below), and fails when no
      commit has it. Labels are not read
      from the environment: a waivable finding passes only when the commit that
      introduced it (found in git history) belongs to a merged pull request
      carrying the matching label and body line (a changed checker file: every
      commit since the signing commit that touched it) (commits/{sha}/pulls API, token in
      GH_TOKEN, repository in GITHUB_REPOSITORY). Any lookup failure, or a
      commit with no such pull request (a direct push), fails the check.

Findings are also written to $GITHUB_STEP_SUMMARY when it is set.
"""

import html.parser
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.request

DIRS = ("connectors", "processors")
UNYANK_LABEL = "registry/allow-unyank"
TIER_LABEL = "registry/allow-tier-change"

CHECKER_LABEL = "registry/allow-checker-change"

FATAL, UNYANK, TIER, CHECKER = "fatal", "unyank", "tier", "checker"
DIRECTIVE = {UNYANK: "allow-unyank", TIER: "allow-tier-change", CHECKER: "allow-checker-change"}
DIRECTIVE_RE = re.compile(r"^[ \t]*(allow-unyank|allow-tier-change|allow-checker-change):[ \t]*(\S+)(?:[ \t]+(\S+))?[ \t]*$", re.MULTILINE)
# Files whose change can weaken this check itself. A change to any of them
# since the base (the PR's base branch, or the commit that signed the published
# index) is a finding that needs the `registry/allow-checker-change` label and
# a visible `allow-checker-change: <path>` body line, and is listed for the
# signing approver.
# go.mod/go.sum: a `replace` of github.com/conduitio/conduit swaps out
# index.Verify without touching any other listed path.
#
# The check that reports a change to these files must not be one of the
# changed files. index-sign.yml and index-schema.yml therefore run the copy of
# index/ci, cmd/index-verify, go.mod and go.sum from the base commit (see
# "TRUST" in index-sign.yml) against the head's entry files.
CHECKER_PATHS = (
    "index/ci/",
    "cmd/index-verify/",
    "cmd/index-sign/",
    ".github/workflows/index-sign.yml",
    ".github/workflows/index-schema.yml",
    "go.mod",
    "go.sum",
)
class RenderError(Exception):
    """The pull request body could not be rendered, so no waiver can be proven."""


def github_renderer(repo, token):
    """body -> HTML with GitHub's own renderer (POST /markdown, gfm, repo context).

    Whether a directive line is visible on the pull request is decided by the
    same renderer GitHub uses, not by a copy of CommonMark's HTML block rules.
    Any error, non-200 response or missing token raises RenderError.
    """
    if not repo or not token:
        def unavailable(body):
            raise RenderError("GITHUB_REPOSITORY/GH_TOKEN not set")
        return unavailable

    cache = {}

    def render(body):
        if body in cache:
            return cache[body]
        data = json.dumps({"text": body, "mode": "gfm", "context": repo}).encode()
        req = urllib.request.Request(
            "https://api.github.com/markdown",
            data=data,
            method="POST",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status != 200:
                    raise RenderError(f"POST /markdown returned HTTP {resp.status}")
                html_text = resp.read().decode("utf-8")
        except RenderError:
            raise
        except Exception as err:  # noqa: BLE001 - any failure means "not proven"
            raise RenderError(f"POST /markdown failed: {err}") from err
        cache[body] = html_text
        return html_text

    return render


# Text inside these is not ordinary visible text (code, or content GitHub
# would not show); attributes are never text.
SKIP_TAGS = {"code", "pre", "script", "style", "template", "textarea", "noscript", "head", "title"}
BLOCK_TAGS = {
    "p", "div", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "table", "thead",
    "tbody", "tr", "td", "th", "br", "hr", "details", "summary", "dl", "dt", "dd", "section", "article",
}
VOID_TAGS = {"br", "hr", "img", "input", "meta", "link", "wbr", "source", "area", "col", "embed", "param", "track"}


class _VisibleText(html.parser.HTMLParser):
    """Collects the text a reader sees without clicking anything.

    Each open element has a frame [tag, visible, collapsed, summary_seen]. A
    collapsed <details> (no `open` attribute) shows only its FIRST <summary>
    child (the one browsers use as its label; GitHub inserts
    <summary>Details</summary> first when the author's is not the first
    child). Everything else inside it, later summaries included, is hidden at
    any depth.
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.stack = [], []

    def _visible_here(self):
        if not self.stack:
            return True
        _, visible, collapsed, _ = self.stack[-1]
        return visible and not collapsed

    def handle_starttag(self, tag, attrs):
        if tag in BLOCK_TAGS:
            self.parts.append("\n")
        if tag in VOID_TAGS:
            return
        if self.stack:
            parent = self.stack[-1]
            _, parent_visible, parent_collapsed, summary_seen = parent
            if tag == "summary" and parent[0] == "details":
                first_summary = not summary_seen
                parent[3] = True
            else:
                first_summary = False
            base = parent_visible if (not parent_collapsed or first_summary) else False
        else:
            base = True
        names = {k for k, _ in attrs}
        hidden = "hidden" in names or any(k == "style" and v and "display" in v for k, v in attrs)
        visible = base and tag not in SKIP_TAGS and not hidden
        self.stack.append([tag, visible, tag == "details" and "open" not in names, False])

    def handle_startendtag(self, tag, attrs):
        if tag in BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        # Pop to the matching open element; GitHub's HTML is well formed.
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break
        if tag in BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._visible_here():
            self.parts.append(data)


def visible_lines(rendered_html):
    """The text lines a reader sees in rendered HTML, stripped, outside code."""
    p = _VisibleText()
    p.feed(rendered_html)
    p.close()
    return [line.strip() for line in "".join(p.parts).split("\n") if line.strip()]


def scope_directive(kind, key):
    """The PR-body line that waives this finding, e.g. "allow-unyank: kafka v0.14.1".

    A label alone waives nothing: the pull request must also name what it
    waives, one line per version (`*` for a removed entry file or
    revocation, which has no version), so a labeled PR cannot carry other
    un-yanks along with the one it was reviewed for.
    """
    # Connectors are named bare, processors as processors/<name>, so a
    # connector and a processor with the same name cannot share a directive.
    if kind == CHECKER:
        return f"{DIRECTIVE[CHECKER]}: {key[0]}"
    path = pathlib.PurePosixPath(key[0])
    name = path.stem if path.parent.name == "connectors" else f"{path.parent.name}/{path.stem}"
    if kind == TIER:
        return f"{DIRECTIVE[TIER]}: {name}"
    target = key[1] if len(key) == 3 else "*"
    return f"{DIRECTIVE[UNYANK]}: {name} {target}"


def scoped(kind, key, body, render):
    """True when body shows the directive line for this finding.

    The body is rendered with GitHub's renderer (render: body -> HTML) and the
    directive counts only as a whole visible text line outside code: text in
    comments, HTML blocks, code fences, inline code or attributes is not seen
    by a reader, so it waives nothing. Raises RenderError when rendering fails.
    """
    want = scope_directive(kind, key).split(":", 1)
    wname, *wrest = want[1].split()
    if not (body or "").strip():
        return False
    for m in DIRECTIVE_RE.finditer("\n".join(visible_lines(render(body)))):
        if m.group(1) == want[0] and m.group(2) == wname and (m.group(3) or None) == (wrest[0] if wrest else None):
            return True
    return False


def payload_of(envelope_text):
    """(index.version, payload) of an index envelope, or (None, None)."""
    try:
        payload = json.loads(envelope_text)["payload"]
        return payload["index"]["version"], payload
    except (json.JSONDecodeError, KeyError, TypeError):
        return None, None


def signing_commit(root, published_index):
    """(sha, index.version): the OLDEST commit whose index/index.json carries the published payload.

    published_index is the verified published envelope (text). The payload is
    compared parsed, not as bytes: a later commit can re-serialize the same
    signed envelope and would otherwise hide every checker change made before
    it. Raises LookupError when no commit carries that payload.
    """
    published_version, published_payload = payload_of(published_index)
    if published_payload is None:
        raise LookupError("the published index has no payload.index.version")
    # --topo-order: parents are listed before their children whatever the commit
    # dates say. Dates are chosen by a commit's author, so with the default
    # order a forged commit carrying the same payload could be made to look
    # like the oldest one and move the point the checker changes are measured from.
    for sha in git(root, "log", "--reverse", "--topo-order", "--format=%H", "HEAD", "--", "index/index.json").split():
        try:
            _, payload = payload_of(git(root, "show", f"{sha}:index/index.json"))
        except subprocess.CalledProcessError:
            continue
        if payload == published_payload:
            return sha, published_version
    raise LookupError(f"no commit in history has index/index.json with the published payload (index.version {published_version})")


def changed_checker_paths(root, rev):
    """Files in CHECKER_PATHS that differ between commit rev and HEAD (commits, not the working tree)."""
    out = git(root, "diff", "--name-only", "--no-renames", "-z", f"{rev}", "HEAD", "--", *CHECKER_PATHS)
    return sorted(p for p in out.split("\0") if p)


def checker_changes(root, signed, published_version):
    """Lines describing changes to CHECKER_PATHS since the commit that signed the published index."""
    stat = git(root, "diff", "--stat", f"{signed}..HEAD", "--", *CHECKER_PATHS).rstrip()
    if not stat:
        return [f"Checker unchanged since {signed[:12]} (published index.version {published_version})."]
    log = git(root, "log", "--format=- %h %an: %s", f"{signed}..HEAD", "--", *CHECKER_PATHS).rstrip()
    return [
        f"**The checker changed since {signed[:12]} (published index.version {published_version}).** "
        "Read these before approving; a weakened checker passes anything:",
        "",
        "```",
        stat,
        "```",
        "",
        log,
    ]


def checker_findings(root, rev):
    """(CHECKER, (path, "checker"), message) for every checker file that differs from rev."""
    return [(CHECKER, (p, "checker"), f"{p}: the checker changed since {rev[:12]}") for p in changed_checker_paths(root, rev)]


def versions_of(entry):
    return [v for v in entry.get("versions") or [] if isinstance(v, dict)]


def duplicates(path, entry, side):
    seen, out = set(), []
    for v in versions_of(entry):
        key = v.get("version")
        if key in seen:
            out.append((FATAL, (path, key, "duplicate"), f"index/{path}: version {key} is listed more than once ({side})"))
        seen.add(key)
    return out


def valid_yank(y):
    return isinstance(y, dict) and isinstance(y.get("reason"), str) and y["reason"].strip() != ""


def compare(base, head):
    """(kind, message) findings for head relative to base."""
    return [(kind, msg) for kind, _, msg in compare_keyed(base, head)]


def compare_keyed(base, head):
    """(kind, key, message) findings for head relative to base.

    The key names what is weakened (path, version, field) independently of
    the current value, so the commit that introduced a finding can be found.

    base and head map a path such as "connectors/kafka.json" to its parsed
    entry; a path missing from head means the file was removed.
    """
    out = []
    for path in sorted(head):
        out += duplicates(path, head[path], "head")
    for path in sorted(base):
        b = base[path]
        out += duplicates(path, b, "base")
        h = head.get(path)
        if h is None:
            out.append((UNYANK, (path, "file"), f"index/{path}: entry file removed (it lists {len(versions_of(b))} published versions)"))
            continue
        if "revocation" in b and "revocation" not in h:
            out.append((UNYANK, (path, "revocation"), f"index/{path}: revocation removed"))
        if "tier" in b and h.get("tier") != b["tier"]:
            now = json.dumps(h["tier"]) if "tier" in h else "absent"
            out.append((TIER, (path, "tier"), f"index/{path}: tier changed from {json.dumps(b['tier'])} to {now}"))
        # Every head entry with a given version is checked, so a weakened
        # duplicate cannot hide behind a strong one in either order.
        head_versions = {}
        for v in versions_of(h):
            head_versions.setdefault(v.get("version"), []).append(v)
        for bv in versions_of(b):
            version = bv.get("version")
            copies = head_versions.get(version)
            if not copies:
                out.append((UNYANK, (path, version, "removed"), f"index/{path}: version {version} removed"))
                continue
            for nv in copies:
                if "yanked" in bv and not valid_yank(nv.get("yanked")):
                    reason = bv["yanked"].get("reason", "") if isinstance(bv["yanked"], dict) else ""
                    now = json.dumps(nv["yanked"]) if "yanked" in nv else "absent"
                    out.append((UNYANK, (path, version, "yanked"), f"index/{path}: version {version} yank removed or invalid, now {now} (was: {reason!r})"))
                if bv.get("deprecated") is True and nv.get("deprecated") is not True:
                    now = json.dumps(nv["deprecated"]) if "deprecated" in nv else "absent"
                    out.append((UNYANK, (path, version, "deprecated"), f"index/{path}: version {version} deprecated changed from true to {now}"))
    return out


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout


def entry_at(root, rev, path):
    """Parsed index/<path> at rev, or None when the file does not exist there."""
    p = subprocess.run(["git", "-C", str(root), "show", f"{rev}:index/{path}"], capture_output=True, text=True)
    if p.returncode != 0:
        if "does not exist" in p.stderr or "exists on disk, but not in" in p.stderr:
            return None
        raise subprocess.CalledProcessError(p.returncode, p.args, p.stdout, p.stderr)
    return json.loads(p.stdout)


def introducing_commit(root, base, key):
    """The commit that introduced finding key, walking index/<path>'s history back from HEAD.

    It is the oldest commit of the newest unbroken run of commits whose version
    of the file shows the finding. Returns None when HEAD does not show it.
    """
    path = key[0]
    commits = git(root, "log", "--format=%H", "HEAD", "--", f"index/{path}").split()
    found = None
    for sha in commits:
        e = entry_at(root, sha, path)
        keys = {k for _, k, _ in compare_keyed({path: base[path]}, {} if e is None else {path: e})}
        if key not in keys:
            break
        found = sha
    return found


def github_pulls(repo, sha, token):
    """Pull requests GitHub associates with commit sha (GET /repos/{repo}/commits/{sha}/pulls)."""
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/commits/{sha}/pulls?per_page=100",
        headers={
            # body_html: GitHub's own rendering of each pull request body,
            # used to decide which waiver lines are visible.
            "Accept": "application/vnd.github.html+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def pr_waiver(root, base, kind, key, label, lookup, edits):
    """(True, why) when the finding came in through a merged PR carrying label and
    naming the finding in its body, else (False, why)."""
    try:
        sha = introducing_commit(root, base, key)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as err:
        return False, f"cannot find the commit that introduced it: {err}"
    if sha is None:
        return False, "cannot find the commit that introduced it in git history"
    return commit_waiver(sha, kind, key, label, lookup, edits)


def checker_waiver(root, signed, key, lookup, edits):
    """(True, why) when EVERY commit since signed that touched the checker file came in through a
    merged PR carrying registry/allow-checker-change and showing `allow-checker-change: <path>`."""
    try:
        shas = git(root, "log", "--format=%H", "--no-merges", "--full-history", f"{signed}..HEAD", "--", key[0]).split()
    except subprocess.CalledProcessError as err:
        return False, f"cannot list the commits that changed it: {err}"
    if not shas:
        return False, "cannot find the commit that changed it in git history"
    whys = []
    for sha in shas:
        ok, why = commit_waiver(sha, CHECKER, key, CHECKER_LABEL, lookup, edits)
        if not ok:
            return False, why
        whys.append(why)
    return True, "; ".join(whys)


def commit_waiver(sha, kind, key, label, lookup, edits):
    """(True, why) when commit sha belongs to a merged PR carrying label and showing the finding's directive."""
    try:
        pulls = lookup(sha)
    except Exception as err:  # noqa: BLE001 - any failure means "not proven", which fails the check
        return False, f"cannot look up the pull request for {sha[:12]}: {err}"
    merged = [p for p in pulls if isinstance(p, dict) and p.get("merged_at")]
    if not merged:
        return False, f"{sha[:12]} did not come from a merged pull request"
    line = scope_directive(kind, key)
    labeled = [p for p in merged if label in [l.get("name") for l in p.get("labels") or [] if isinstance(l, dict)]]
    numbers = ", ".join(f"#{p.get('number')}" for p in merged)
    if not labeled:
        return False, f"introduced by {sha[:12]} in {numbers}, which does not carry {label}"
    for p in labeled:
        try:
            shown = scoped(kind, key, p.get("body"), pr_body_html(p))
        except RenderError as err:
            return False, f"introduced by {sha[:12]} in #{p.get('number')}, whose body cannot be rendered to check `{line}`: {err}"
        if shown:
            ok, why = not_edited_after_merge(p, edits)
            if not ok:
                return False, f"introduced by {sha[:12]} in #{p.get('number')}, which shows `{line}`, but {why}"
            return True, f"introduced by {sha[:12]} in #{p.get('number')}, which carries {label} and the line `{line}`"
    return False, f"introduced by {sha[:12]} in {numbers}, which carries {label} but does not show the line `{line}`"


def github_pr_edits(repo, token):
    """number -> {"lastEditedAt", "mergedAt"} of a pull request, via GraphQL."""

    def edits(number):
        if not repo or not token:
            raise RenderError("GITHUB_REPOSITORY/GH_TOKEN not set")
        owner, name = repo.split("/", 1)
        query = (
            "query($owner:String!,$name:String!,$number:Int!)"
            "{repository(owner:$owner,name:$name){pullRequest(number:$number){lastEditedAt mergedAt}}}"
        )
        data = json.dumps({"query": query, "variables": {"owner": owner, "name": name, "number": int(number)}}).encode()
        req = urllib.request.Request(
            "https://api.github.com/graphql",
            data=data,
            method="POST",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            out = json.load(resp)
        if out.get("errors"):
            raise RenderError(f"GraphQL errors: {out['errors']}")
        return out["data"]["repository"]["pullRequest"]

    return edits


def not_edited_after_merge(pull, edits):
    """(True, "") unless the PR body was edited after merge or that cannot be told.

    The body that waived the finding must be the one reviewed at merge: a body
    edited later (by the author, or anyone with write access) could add a
    waiver line nobody reviewed. A missing field or a failed lookup waives
    nothing.
    """
    try:
        info = edits(pull.get("number"))
        if not isinstance(info, dict) or "lastEditedAt" not in info or "mergedAt" not in info:
            raise KeyError("lastEditedAt/mergedAt missing")
        merged, edited = info["mergedAt"], info["lastEditedAt"]
        if not merged:
            return False, "GitHub reports no mergedAt for it"
        if edited is None:
            return True, ""

        def ts(v):
            return datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))

        if ts(edited) > ts(merged):
            return False, f"its body was edited after merge ({edited} > {merged})"
        return True, ""
    except Exception as err:  # noqa: BLE001 - any failure means "not proven"
        return False, f"cannot tell whether its body was edited after merge: {err}"


def pr_body_html(pull):
    """A renderer that returns the pull request's own body_html (from the API).

    The signing-time check uses GitHub's rendering of the merged PR as stored,
    not a re-render. A missing body_html raises RenderError, so nothing is
    waived.
    """

    def render(body):
        html_text = pull.get("body_html") if isinstance(pull, dict) else None
        if not isinstance(html_text, str):
            raise RenderError(f"#{pull.get('number') if isinstance(pull, dict) else '?'} has no body_html")
        return html_text

    return render


def load_base(root, rev):
    """Entry files at rev, keyed like compare() expects. Raises on any git or JSON error."""
    out = {}
    for d in DIRS:
        # A directory the base does not have lists nothing; a bad revision is an error.
        for path in git(root, "ls-tree", "--name-only", rev, "--", f"index/{d}/").splitlines():
            if path.endswith(".json"):
                out[path.removeprefix("index/")] = json.loads(git(root, "show", f"{rev}:{path}"))
    return out


def load_head(root):
    out = {}
    for d in DIRS:
        directory = root / "index" / d
        for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
            # A file that does not parse is reported by validate_entries.py;
            # here it must not read as "removed" nor pass silently.
            out[f"{d}/{path.name}"] = json.loads(path.read_text())
    return out


def summary(lines):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a") as f:
        f.write("## Published versions are append-only\n\n" + "\n".join(lines) + "\n")


def parse_args(args):
    """{"rev": str|None, "base_json": [paths], "from_prs": bool, "published_index": path|None} or None."""
    out = {"rev": None, "base_json": [], "from_prs": False, "published_index": None}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--waivers-from-prs":
            out["from_prs"] = True
        elif a in ("--base-json", "--published-index"):
            if i + 1 >= len(args) or not args[i + 1]:
                return None
            if a == "--base-json":
                out["base_json"].append(args[i + 1])
            else:
                out["published_index"] = args[i + 1]
            i += 1
        elif a and not a.startswith("-") and out["rev"] is None:
            out["rev"] = a
        else:
            return None
        i += 1
    if bool(out["rev"]) == bool(out["base_json"]):
        return None
    return out


def main(argv, lookup=None, root=None, render=None, edits=None):
    opts = parse_args(argv[1:])
    root = root or pathlib.Path(__file__).resolve().parents[2]
    if opts is None:
        print(
            "::error::usage: check_append_only.py <base-git-revision> | "
            "--base-json <file> [--base-json <file>...] [--published-index <file>] [--waivers-from-prs]"
        )
        return 2
    bases = []  # (label, entries)
    if opts["base_json"]:
        for path in opts["base_json"]:
            try:
                b = json.loads(pathlib.Path(path).read_text())
                if not isinstance(b, dict) or not b:
                    raise ValueError("not a non-empty JSON object")
            except (OSError, ValueError) as err:
                print(f"::error::cannot read the signed base {path}: {err}")
                return 2
            bases.append((f"signed payload {path}", b))
    else:
        try:
            b = load_base(root, opts["rev"])
        except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as err:
            detail = getattr(err, "stderr", "") or err
            print(f"::error::cannot compare entry files with base {opts['rev']}: {str(detail).strip()}")
            return 2
        if not b:
            print(f"::error::base {opts['rev']} has no entry files under index/connectors or index/processors")
            return 2
        bases.append((opts["rev"], b))
    try:
        head = load_head(root)
    except (json.JSONDecodeError, OSError) as err:
        print(f"::error::cannot read the entry files: {err}")
        return 2

    report = []
    checker_base = None  # the commit the checker files are compared with
    try:
        if opts["published_index"] is not None:
            checker_base, published_version = signing_commit(root, pathlib.Path(opts["published_index"]).read_text())
            report += checker_changes(root, checker_base, published_version) + [""]
        elif opts["rev"]:
            checker_base = opts["rev"]
        checker_found = checker_findings(root, checker_base) if checker_base else []
    except (LookupError, subprocess.CalledProcessError, OSError) as err:
        print(f"::error::cannot list checker changes since the published index or base: {err}")
        summary([f"**Cannot list checker changes:** {err}"])
        return 2

    # A change must be append-only against every base. Findings are merged by
    # key; each keeps the base it was found against, for attribution.
    findings, seen = [], set()
    for _, b in bases:
        for kind, key, msg in compare_keyed(b, head):
            if (kind, key) not in seen:
                seen.add((kind, key))
                findings.append((kind, key, msg, b))
    label_base = " and ".join(l for l, _ in bases)

    findings += [(kind, key, msg, None) for kind, key, msg in checker_found]
    label = {UNYANK: UNYANK_LABEL, TIER: TIER_LABEL, CHECKER: CHECKER_LABEL}
    failing = []
    if render is None:
        render = github_renderer(os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN"))
    if opts["from_prs"]:
        if lookup is None:
            repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN")
            lookup = (lambda sha: github_pulls(repo, sha, token)) if repo and token else None
        if edits is None:
            edits = github_pr_edits(os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN"))
        for kind, key, msg, b in findings:
            if kind == FATAL:
                failing.append(msg)
                continue
            if lookup is None:
                ok, why = False, "GITHUB_REPOSITORY/GH_TOKEN not set, so no pull request can be checked"
            elif kind == CHECKER:
                ok, why = checker_waiver(root, checker_base, key, lookup, edits)
            else:
                ok, why = pr_waiver(root, b, kind, key, label[kind], lookup, edits)
            if ok:
                print(f"::warning::{msg} (waived: {why})")
                report.append(f"- waived: {msg} ({why})")
            else:
                failing.append(f"{msg} (not waived: {why})")
    else:
        labeled = {
            UNYANK: os.environ.get("INDEX_ALLOW_UNYANK") == "true",
            TIER: os.environ.get("INDEX_ALLOW_TIER_CHANGE") == "true",
            CHECKER: os.environ.get("INDEX_ALLOW_CHECKER_CHANGE") == "true",
        }
        body = os.environ.get("INDEX_PR_BODY", "")
        for kind, key, msg, _ in findings:
            if kind == FATAL or not labeled[kind]:
                failing.append(msg)
            else:
                try:
                    shown = scoped(kind, key, body, render)
                    why = f"the pull request body does not show the line `{scope_directive(kind, key)}`"
                except RenderError as err:
                    shown, why = False, f"the pull request body cannot be rendered to check `{scope_directive(kind, key)}`: {err}"
                if not shown:
                    failing.append(f"{msg} (the {label[kind]} label is set, but {why})")
                    continue
                print(f"::warning::{msg} (allowed by the {label[kind]} label and `{scope_directive(kind, key)}`)")
                report.append(f"- waived by {label[kind]}: {msg}")
    for msg in failing:
        print(f"::error::{msg}")
        report.append(f"- **failing**: {msg}")
    if failing:
        lines = sorted({scope_directive(k, key) for k, key, _, _ in findings if k in label})
        hint = (
            " If intended, a maintainer adds the matching label to the pull request that makes the change, "
            "states why, and adds one body line per waived item: " + "; ".join(lines)
            if lines
            else ""
        )
        print(f"{len(failing)} finding(s) against base {label_base}.{hint}", file=sys.stderr)
        summary([f"Base: {label_base}", ""] + report)
        return 1
    ok = f"no published version removed, duplicated or weakened and no tier changed (base {label_base})"
    print(ok)
    summary([ok, ""] + report)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
