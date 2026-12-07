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
2. `index-schema.yml` runs `ci/validate_entries.py` and `ci/check_spec_names.py` on the pull
   request. A maintainer checks every pinned artifact and sigstore bundle against the GitHub
   release before merging.
3. After merge, a maintainer dispatches `index-sign` (`.github/workflows/index-sign.yml`). It is
   gated on the `registry-signing` Environment's required reviewer, re-runs the entry validation,
   assembles the payload, root-signs it with the ceremony key, and pushes the signed `index.json`
   to `main` with the `registry-sign-deploy` deploy key. Merging an entry changes nothing a client
   sees until this runs.

A local checkout cannot sign: the root key exists only in that Environment. Do not edit
`index.json` by hand; an edit invalidates the root signature.

## How the index is published

The deploy-key push of a signed `index.json` runs `.github/workflows/deploy.yml` (path filter
`index/**`), and `index-sign` also dispatches it. `deploy.yml` runs `.github/scripts/index-gate.py`,
a structural gate (schemaVersion 1, integer `index.version`, a structurally valid `root`-role
signature, a source file for every entry), then publishes `index.json` alone to this repository's
GitHub Pages project at `https://index.conduitdata.io/index.json`. No UI build is in this path. The
gate checks shape, not cryptography: the ceremony signs, and both the install client and
`ConduitIO/conduit-registry-ui`'s build verify the root signature with the conduit verifier.

The CLI's default URL (`https://registry.conduitdata.io/index.json`, `registry.DefaultIndexURL`)
does not move. It is served by `ConduitIO/conduit-registry-ui`'s build output (`dist/index.json`, a
byte-copy of the verified index), which rebuilds on `repository_dispatch(registry-index-updated)`
from `deploy.yml` and on a daily cron.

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

## Layout

```text
index/
  index-schema.json   # frozen schemaVersion-1 JSON Schema (byte-identical mirror of ConduitIO/conduit)
  index.json           # the live root-signed index, written only by the index-sign workflow
  connectors/           # per-connector source files index-sign assembles into index.json (connectors[])
  processors/           # per-processor source files index-sign assembles into index.json (processors[])
  ci/                    # validate_entries.py: schema, trust and spec-name checks of the entry files,
                         # run by index-schema.yml and before signing in index-sign.yml;
                         # spec-names.json; test_validate_entries.py. Artifact re-verification is
                         # still TODO (PR-2)
```
