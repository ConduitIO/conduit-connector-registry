#!/usr/bin/env python3
"""Re-capture rendered-bodies.json from GitHub's renderer.

Each case's body is rendered with POST /markdown (gfm, this repository as
context) and the HTML is stored next to it, so the unit tests run against what
GitHub really produces without calling the API. `visible` is the expected
decision for the line `allow-unyank: kafka v0.14.1`, written by hand from
what GitHub shows; the tests check the checker against it.

Run: GH_TOKEN=$(gh auth token) python index/ci/testdata/capture_rendered.py
"""

import json
import os
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import check_append_only as cao  # noqa: E402

REPO = "ConduitIO/conduit-connector-registry"
L = "allow-unyank: kafka v0.14.1"

CASES = [
    # name, body, visible
    ("plain line", f"Why.\n{L}\nmore\n", True),
    ("CRLF with several directives", f"Why.\r\n{L}\r\nallow-unyank: kafka v0.15.0\r\nallow-tier-change: kafka\r\nmore\r\n", True),
    ("CR only", f"Why.\r{L}\rmore\r", True),
    ("bullet item", f"- {L}\n", True),
    ("after a closed comment", f"<!-- a -->\n{L}\n", True),
    ("after a --!> comment", f"<!-- a --!>\n{L}\n", True),
    ("after an empty <!--> comment", f"<!-->\n{L}\n", True),
    ("after an empty <!---> comment", f"<!--->\n{L}\n", True),
    ("after a 4-backtick fence closed by 5", f"````\nx\n`````\n{L}\n", True),
    ("after a tilde fence", f"~~~\nx\n~~~\n{L}\n", True),
    ("after a fence closed with indent 3", f"```\nx\n   ```\n{L}\n", True),
    ("after a fence containing <!--", f"```\n<!--\n```\n\n{L}\n", True),
    ("after a fence inside a comment", f"<!--\n```\n-->\n{L}\n", True),
    ("tab-indented backticks are not a fence", f"Why.\n\t```\n\n{L}\n", True),
    ("backtick in the info string is not a fence", f"``` a`b\n{L}\n", True),
    ("inside collapsed details", f"<details><summary>s</summary>\n\n{L}\n\n</details>\n", False),
    ("inside open details", f"<details open><summary>s</summary>\n\n{L}\n\n</details>\n", True),
    ("in the summary of collapsed details", f"<details><summary>{L}</summary>\n\nx\n\n</details>\n", True),
    ("collapsed details nested in open details", f"<details open><summary>a</summary>\n\n<details><summary>b</summary>\n\n{L}\n\n</details>\n\n</details>\n", False),
    ("open details nested in collapsed details", f"<details><summary>a</summary>\n\n<details open><summary>b</summary>\n\n{L}\n\n</details>\n\n</details>\n", False),
    ("second summary of collapsed details", f"<details><summary>s</summary><summary>{L}</summary>x</details>\n", False),
    ("summary that is not the first child", f"<details>\n\nintro\n\n<summary>{L}</summary>\n\nx\n\n</details>\n", False),
    ("summary after a paragraph", f"<details><p>p</p><summary>{L}</summary></details>\n", False),
    ("second summary of open details", f"<details open><summary>s</summary><summary>{L}</summary>x</details>\n", True),
    ("after collapsed details", f"<details><summary>s</summary>\n\nx\n\n</details>\n\n{L}\n", True),
    ("unclosed comment", f"Why.\n<!-- note\n{L}\n", False),
    ("CRLF unclosed comment", f"<!--\r\n{L}\r\n", False),
    ("comment closed with --!>", f"<!-- x\n{L}\n--!>\n", False),
    ("multi-line comment", f"<!--\n{L}\n-->\n", False),
    ("4-backtick fence with a 3-backtick line inside", f"````\n```\n{L}\n````\n", False),
    ("4-tilde fence", f"~~~~\n{L}\n~~~~\n", False),
    ("unclosed backtick fence", f"```\n{L}\n", False),
    ("unclosed tilde fence", f"~~~\n{L}\n", False),
    ("fence closed by the other character", f"```\n~~~\n{L}\n", False),
    ("shorter closer does not close", f"`````\n````\n{L}\n", False),
    ("closer indented 4 spaces does not close", f"```\n    ```\n{L}\n", False),
    ("tilde fence with an info string", f"~~~ text\n{L}\n~~~\n", False),
    ("fence in a list item", f"- item\n\n  ```\n  {L}\n  ```\n", False),
    ("processing instruction", f"<?\n{L}\n?>\n", False),
    ("unclosed processing instruction", f"Why.\n\n<?php x\n{L}\n", False),
    ("declaration", f"<!X\n{L}\n>\n", False),
    ("CDATA", f"<![CDATA[\n{L}\n]]>\n", False),
    ("inline code", f"Why `{L}`\n", False),
    ("indented code block", f"Why.\n\n    {L}\n", False),
    ("image alt attribute", f'x <img alt="{L}"> y\n', False),
    ("part of a longer line", f"Why: {L}\n", False),
]


def main():
    render = cao.github_renderer(REPO, os.environ.get("GH_TOKEN"))
    out = [{"name": n, "body": b, "visible": v, "html": render(b)} for n, b, v in CASES]
    (HERE / "rendered-bodies.json").write_text(json.dumps(out, indent=1) + "\n")
    print(f"captured {len(out)} cases")


if __name__ == "__main__":
    main()
