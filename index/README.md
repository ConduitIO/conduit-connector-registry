# index/

The signed connector registry index, the per-entry source files it is built from, and the CI that
checks them.

## How the index is built and signed

`index.json` is a signed envelope at schemaVersion 1. Its `payload.connectors[]` is assembled from
`connectors/*.json` and `payload.processors[]` from `processors/*.json` by `cmd/index-sign`, which
also bumps `index.version` and root-signs the result. Today it carries 18 connectors and 2
processors (`ai.chunk` and `ai.embed`).

1. A connector release runs `ConduitIO/connector-publish-action`, whose register step opens a pull
   request here that adds the release's version object to `connectors/<name>.json`. Several of
   those may be reconciled into one pull request; the version objects are copied verbatim.
2. `index-schema.yml` runs `ci/validate_entries.py`, `ci/check_append_only.py` and
   `ci/check_spec_names.py` on the pull request. `check_append_only.py` fails when the change
   lists a version twice (never waivable), removes a published version or entry file, removes
   or invalidates a version's `yanked`, drops a `deprecated: true` or an entry's `revocation`,
   or removes or changes a top-level `tier`, compared with the base branch. An intended un-yank
   or removal needs the `registry/allow-unyank` label, an intended tier change the
   `registry/allow-tier-change` label, and in either case a reason plus one body line per waived
   item (`allow-unyank: kafka v0.14.1`, `allow-unyank: kafka *` for a removed file or revocation,
   `allow-tier-change: elasticsearch`; a processor is `processors/<name>`). A label waives nothing
   the body does not name. A line counts only if GitHub's renderer (`POST /markdown`) shows it as
   visible text outside code and outside a collapsed `<details>` (signing uses the merged PR's
   `body_html`); if there is no rendering, nothing is waived.
   A maintainer checks every pinned artifact and sigstore bundle against the GitHub
   release before merging.
3. After merge, a maintainer dispatches `index-sign` (`.github/workflows/index-sign.yml`). An
   ungated first job verifies the root signatures of the local `index.json` and of the published
   index (`cmd/index-verify`, `index.Verify` with the pinned root key), refuses a local
   `index.version` older than the published one, and runs `check_append_only.py` against both
   signed payloads. That job does not run the head's copy of the checker: it replaces `index/ci`,
   `cmd/index-verify`, `go.mod` and `go.sum` with the copy from the commit that signed the published
   index (the tree the last approved signing ran; before the first signing after the audit existed,
   from the pinned `TRUSTED_BOOTSTRAP` commit) and runs it against the head's entry files, so a
   change to the checker is judged by the checker as it was before the change. Python runs with `-I`
   (no checkout or script directory on `sys.path`), the overlay deletes a head `go.work`, `go.work.sum` and
   `vendor/` and the job builds with `GOWORK=off GOFLAGS=-mod=readonly`, and the signing commit is
   chosen in topological order and must be an ancestor of `origin/main`. Each changed checker
   file (`index/ci`, `cmd/index-verify`, `cmd/index-sign`, `index-sign.yml`, `index-schema.yml`, `go.mod`, `go.sum`)
   is a finding that needs the `registry/allow-checker-change` label and an
   `allow-checker-change: <path>` body line on the merged PR of every commit that touched it, and
   is listed in the run summary. `index-schema.yml` likewise runs the base branch's copy of
   `check_append_only.py`, installs the base's `requirements.txt` and runs it before any step that runs the
   head's code. The `sign` job (which holds the root key) takes `cmd/index-sign`, `index/ci`, `go.mod` and
   `go.sum` from the same trusted commit; a change to the signer or validator therefore takes effect for
   signing one signing cycle after it merges. What stays unprotected is this workflow file at the dispatch SHA: the
   approver reads its diff since the signing commit. A finding is waived only if the commit that
   introduced it came from a merged pull request with the matching label and body line. The signing job
   then waits for the `registry-signing` Environment's required reviewer, re-runs the entry
   validation, assembles the payload, root-signs it with the ceremony key, and pushes the signed `index.json`
   to `main` with the `registry-sign-deploy` deploy key. Merging an entry changes nothing a client
   sees until this runs.

A local checkout cannot sign: the root key exists only in that Environment. Do not edit
`index.json` by hand; an edit invalidates the root signature.

`index-schema.json` is copied alongside it (also frozen, schemaVersion 1) so this repo is
self-contained for schema validation without reaching back into `ConduitIO/conduit`. It is kept
**byte-identical** to the authoritative copy at
`docs/design-documents/registry-index/index-schema.json` in `ConduitIO/conduit` (the two are the
same document); re-sync by copying that file over this one whenever the frozen schema changes.

## What's still missing

- index-CI artifact re-verification: a job that re-fetches every artifact, recomputes its sha256,
  and re-runs `cosign verify` against the pinned identity before a content change merges
  (registry-plan-v2.md §2.1, §10's reviewer checklist). Until it exists, that check is done by hand
  in review.
- Root-signature verification in the web build. `web/` treats `index.json` as structurally valid
  but unverified; see `web/src/lib/verifyIndex.ts` for the stubbed step. The install client does
  verify the signature.

## Layout

```text
index/
  index-schema.json   # frozen schemaVersion-1 JSON Schema (byte-identical mirror of ConduitIO/conduit)
  index.json           # the live root-signed index, written only by the index-sign workflow
  connectors/           # per-connector source files index-sign assembles into index.json (connectors[])
  processors/           # per-processor source files index-sign assembles into index.json (processors[])
  ci/                    # validate_entries.py: schema, trust and spec-name checks of the entry files,
                         # run by index-schema.yml and before signing in index-sign.yml;
                         # check_append_only.py: no duplicate or removed version, no weakened yank,
                         # no tier change (PRs and pushes to main against the base revision;
                         # index-sign.yml against the verified signed payload);
                         # spec-names.json; test_validate_entries.py. Artifact re-verification is
                         # still TODO (PR-2)
```
