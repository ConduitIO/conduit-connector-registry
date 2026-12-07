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

Editing `yanked.reason`/`yankedAt` is allowed; so are adding a yank, a
deprecation, a revocation and new versions. With a label the waived findings
are printed as warnings. When the base cannot be read the check fails: it
cannot tell whether the change is safe, so it does not guess.

Usage:
  check_append_only.py <base-git-revision>
  check_append_only.py --signed-base
      Base is the commit that wrote the root signature index/index.json
      carries now: the newest commit by the signer bot that touched
      index/index.json, required to hold the same index/index.json as HEAD.
      index-sign.yml uses this before signing. It fails when no such commit
      exists, and never falls back to HEAD~1.
"""

import json
import os
import pathlib
import subprocess
import sys

DIRS = ("connectors", "processors")
UNYANK_LABEL = "registry/allow-unyank"
TIER_LABEL = "registry/allow-tier-change"
SIGNER_EMAIL = "registry-signer@conduitdata.io"
SIGN_SUBJECT = "chore(index): root-sign index/index.json"

FATAL, UNYANK, TIER = "fatal", "unyank", "tier"


def versions_of(entry):
    return [v for v in entry.get("versions") or [] if isinstance(v, dict)]


def duplicates(path, entry, side):
    seen, out = set(), []
    for v in versions_of(entry):
        key = v.get("version")
        if key in seen:
            out.append((FATAL, f"index/{path}: version {key} is listed more than once ({side})"))
        seen.add(key)
    return out


def valid_yank(y):
    return isinstance(y, dict) and isinstance(y.get("reason"), str) and y["reason"].strip() != ""


def compare(base, head):
    """(kind, message) findings for head relative to base.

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
            out.append((UNYANK, f"index/{path}: entry file removed (it lists {len(versions_of(b))} published versions)"))
            continue
        if "revocation" in b and "revocation" not in h:
            out.append((UNYANK, f"index/{path}: revocation removed"))
        if "tier" in b and h.get("tier") != b["tier"]:
            now = json.dumps(h["tier"]) if "tier" in h else "absent"
            out.append((TIER, f"index/{path}: tier changed from {json.dumps(b['tier'])} to {now}"))
        # Every head entry with a given version is checked, so a weakened
        # duplicate cannot hide behind a strong one in either order.
        head_versions = {}
        for v in versions_of(h):
            head_versions.setdefault(v.get("version"), []).append(v)
        for bv in versions_of(b):
            version = bv.get("version")
            copies = head_versions.get(version)
            if not copies:
                out.append((UNYANK, f"index/{path}: version {version} removed"))
                continue
            for nv in copies:
                if "yanked" in bv and not valid_yank(nv.get("yanked")):
                    reason = bv["yanked"].get("reason", "") if isinstance(bv["yanked"], dict) else ""
                    now = json.dumps(nv["yanked"]) if "yanked" in nv else "absent"
                    out.append((UNYANK, f"index/{path}: version {version} yank removed or invalid, now {now} (was: {reason!r})"))
                if bv.get("deprecated") is True and nv.get("deprecated") is not True:
                    now = json.dumps(nv["deprecated"]) if "deprecated" in nv else "absent"
                    out.append((UNYANK, f"index/{path}: version {version} deprecated changed from true to {now}"))
    return out


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout


def signed_base(root):
    """The commit that wrote HEAD's index/index.json, or an error string."""
    log = git(root, "log", "--format=%H%x09%ae%x09%s", "HEAD", "--", "index/index.json").splitlines()
    for line in log:
        sha, email, subject = (line.split("\t", 2) + ["", ""])[:3]
        if email == SIGNER_EMAIL and subject == SIGN_SUBJECT:
            if git(root, "rev-parse", f"{sha}:index/index.json") != git(root, "rev-parse", "HEAD:index/index.json"):
                return None, (
                    f"index/index.json at HEAD differs from the one the last root-sign commit {sha[:12]} wrote; "
                    "the signed index was changed outside index-sign"
                )
            return sha, None
    return None, "no root-sign commit found in the history of index/index.json (shallow clone?)"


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


def main(argv):
    if len(argv) != 2 or not argv[1]:
        print("::error::check_append_only.py needs the base git revision (or --signed-base) to compare against")
        return 2
    root = pathlib.Path(__file__).resolve().parents[2]
    try:
        rev = argv[1]
        if rev == "--signed-base":
            rev, err = signed_base(root)
            if err:
                print(f"::error::cannot find the signed base: {err}")
                return 2
        base = load_base(root, rev)
        head = load_head(root)
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as err:
        detail = getattr(err, "stderr", "") or err
        print(f"::error::cannot compare entry files with base {argv[1]}: {str(detail).strip()}")
        return 2
    if not base:
        print(f"::error::base {rev} has no entry files under index/connectors or index/processors")
        return 2

    waived = {
        UNYANK: os.environ.get("INDEX_ALLOW_UNYANK") == "true",
        TIER: os.environ.get("INDEX_ALLOW_TIER_CHANGE") == "true",
        FATAL: False,
    }
    label = {UNYANK: UNYANK_LABEL, TIER: TIER_LABEL}
    findings = compare(base, head)
    failing = [(k, m) for k, m in findings if not waived[k]]
    for kind, msg in findings:
        if waived[kind]:
            print(f"::warning::{msg} (allowed by the {label[kind]} label)")
    for kind, msg in failing:
        print(f"::error::{msg}")
    if failing:
        hints = sorted({label[k] for k, _ in failing if k in label})
        hint = f" If intended, a maintainer adds the {' / '.join(hints)} label and states why in the pull request." if hints else ""
        print(f"{len(failing)} finding(s) against base {rev}.{hint}", file=sys.stderr)
        return 1
    print(f"no published version removed, duplicated or weakened and no tier changed (base {rev})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
