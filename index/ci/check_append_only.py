#!/usr/bin/env python3
r"""Refuse a change that removes a published version or weakens a yank.

Entries in index/connectors/*.json and index/processors/*.json are append-only
once published (index-schema.json, the `versions` descriptions). A pull request
opened by connector-publish-action for kafka v0.20.1 (registry #129) rebuilt
kafka.json and, on the way, deleted the `yanked` object and reset `deprecated`
to false on the six versions #128 had yanked for a SEV-0 data-loss bug. Every
other check was green. This script compares the entry files with a base
revision and fails when the change:

- removes an entry file, or a version that the base lists;
- removes `yanked` from a version that had it;
- turns `deprecated` from true into false or removes it (absent means false);
- removes an entry's `revocation`.

Editing `yanked.reason`/`yankedAt` is allowed; so are adding a yank, a
deprecation, a revocation and new versions.

An intended un-yank (or removal) needs an explicit opt-in: the pull request
carries the `registry/allow-unyank` label, which index-schema.yml passes in as
INDEX_ALLOW_UNYANK=true. With it the findings are still printed, as warnings,
and the check passes. Without a base revision the check fails: it cannot tell
whether the change is safe, so it does not guess.

Usage: check_append_only.py <base-git-revision>
"""

import json
import os
import pathlib
import subprocess
import sys

DIRS = ("connectors", "processors")
OPT_IN_LABEL = "registry/allow-unyank"


def versions_by_id(entry):
    """version string -> version object. A duplicate is reported by the schema check."""
    return {v.get("version"): v for v in entry.get("versions") or [] if isinstance(v, dict)}


def compare(base, head):
    """Findings for head relative to base.

    base and head map a path such as "connectors/kafka.json" to its parsed
    entry; a path missing from head means the file was removed.
    """
    out = []
    for path in sorted(base):
        b = base[path]
        h = head.get(path)
        if h is None:
            out.append(f"index/{path}: entry file removed (it lists {len(b.get('versions') or [])} published versions)")
            continue
        if "revocation" in b and "revocation" not in h:
            out.append(f"index/{path}: revocation removed")
        hv = versions_by_id(h)
        for version, bv in versions_by_id(b).items():
            nv = hv.get(version)
            if nv is None:
                out.append(f"index/{path}: version {version} removed")
                continue
            if "yanked" in bv and "yanked" not in nv:
                reason = bv["yanked"].get("reason", "") if isinstance(bv["yanked"], dict) else ""
                out.append(f"index/{path}: version {version} yanked removed (was: {reason!r})")
            if bv.get("deprecated") is True and nv.get("deprecated") is not True:
                now = json.dumps(nv["deprecated"]) if "deprecated" in nv else "absent"
                out.append(f"index/{path}: version {version} deprecated changed from true to {now}")
    return out


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout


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
        print("::error::check_append_only.py needs the base git revision to compare against")
        return 2
    root = pathlib.Path(__file__).resolve().parents[2]
    try:
        base = load_base(root, argv[1])
        head = load_head(root)
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as err:
        detail = getattr(err, "stderr", "") or err
        print(f"::error::cannot compare entry files with base {argv[1]}: {str(detail).strip()}")
        return 2
    if not base:
        print(f"::error::base {argv[1]} has no entry files under index/connectors or index/processors")
        return 2

    findings = compare(base, head)
    if not findings:
        print(f"no published version removed and no yank, deprecation or revocation weakened (base {argv[1]})")
        return 0
    if os.environ.get("INDEX_ALLOW_UNYANK") == "true":
        for line in findings:
            print(f"::warning::{line} (allowed by the {OPT_IN_LABEL} label)")
        return 0
    for line in findings:
        print(f"::error::{line}")
    print(
        f"{len(findings)} published version(s) removed or yank/deprecation/revocation weakened. "
        f"If this is intended, a maintainer adds the {OPT_IN_LABEL} label and states why in the pull request.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
