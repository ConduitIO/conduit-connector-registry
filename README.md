# conduit-connector-registry

Signed connector registry: the index `conduit connectors install` resolves against, and its
build-free publication. TUF-lite signed, cosign/SLSA-verified. The web UI lives in
`ConduitIO/conduit-registry-ui`.

## Layout

```text
conduit-connector-registry/
  index/     # the root-signed index (index.json), its schema, the per-entry source files it is
             # assembled from, and the entry CI. See index/README.md.
  cmd/       # index-sign: the ceremony signer (assembles + root-signs index/index.json)
  .github/   # workflows: index-sign.yml (ceremony), deploy.yml (build-free publication),
             # index-schema.yml (entry CI), ci.yml (structural index gate),
             # index-staleness-alarm.yml (freshness alarm), root-keygen.yml (key custody
             # bootstrap), go-ci.yml (signer round-trip tests)
```

## What this repo owns

- **The signed index** (`index/index.json`), served **build-free** at
  `https://index.conduitdata.io/index.json`, the canonical publication path. `index-sign.yml`
  pushes the root-signed envelope to `main` with the `registry-sign-deploy` deploy key; that push
  (and the ceremony's explicit dispatch) runs `deploy.yml`, which runs the structural gate
  (`.github/scripts/index-gate.py`) and publishes the file to this repository's GitHub Pages
  project with **no UI build in the path**. It then sends
  `repository_dispatch(registry-index-updated)` to `ConduitIO/conduit-registry-ui` so the site
  rebuilds.
- The web UI is **not** here. It lives in `ConduitIO/conduit-registry-ui` and is deployed at
  `https://registry.conduitdata.io`. The URL the CLI fetches by default
  (`registry.DefaultIndexURL`, `https://registry.conduitdata.io/index.json`) is served by that
  site's build output: `dist/index.json`, a byte-copy of the index after the conduit verifier
  root-verified it. Same signed bytes, and a UI build failure can delay a site refresh but never
  blocks publication at the canonical host.

## Status

`index/index.json` is the live index: 18 connectors and 2 processors, assembled from
`index/connectors/*.json` and `index/processors/*.json` and root-signed by the `index-sign` workflow
with the ceremony key held in the `registry-signing` Environment. `conduit connectors install`
verifies that signature against the root key embedded in the client.

`ConduitIO/conduit-registry-ui` builds from the published file and verifies the root signature
with the conduit CLI's own verifier and compiled-in anchors before it renders anything. See
`index/README.md` for how an entry is added and signed, and what is still missing.

## What a listing does and does not attest

An entry pins two things per artifact: a keyless cosign signature from the connector repository's own
`publish.yml` at a release tag (`publisher.expectedIdentityPattern`), and SLSA provenance from
`slsa-github-generator`. Together they say which repository and workflow built the artifact, from which commit,
on a GitHub-hosted runner.

They do not attest the code of the actions that workflow called. In particular, the provenance does not record
which `ConduitIO/connector-publish-action` code ran the build and signing steps. A workflow that calls the action
by a moving tag (`@v1`) builds with whatever that tag pointed to at the time.

Going forward, a connector's `publish.yml` must pin `ConduitIO/connector-publish-action` and `actions/checkout`
to full commit SHAs. A reviewer adding a new entry or version checks the pin in `publish.yml` at the release tag,
not only the signature. As of 2026-10-14 no listed connector meets this yet: the core connectors call `@v1` and
`actions/checkout@v4`, and `pgvector` pins the action to the `v1.0.7` tag, which is still movable. The nine
community connectors were released from `@v1` and `@v4`, and their pin pull requests are open:
[activemq-artemis#83](https://github.com/conduitio-labs/conduit-connector-activemq-artemis/pull/83),
[kinesis#573](https://github.com/conduitio-labs/conduit-connector-kinesis/pull/573),
[materialize#153](https://github.com/conduitio-labs/conduit-connector-materialize/pull/153),
[mongo#204](https://github.com/conduitio-labs/conduit-connector-mongo/pull/204),
[neo4j#135](https://github.com/conduitio-labs/conduit-connector-neo4j/pull/135),
[pulsar#91](https://github.com/conduitio-labs/conduit-connector-pulsar/pull/91),
[rabbitmq#90](https://github.com/conduitio-labs/conduit-connector-rabbitmq/pull/90),
[redis#194](https://github.com/conduitio-labs/conduit-connector-redis/pull/194),
[sqs#617](https://github.com/conduitio-labs/conduit-connector-sqs/pull/617).

The nine listed releases were checked after the fact: the GitHub Actions job logs of each release's publish run
show `ConduitIO/connector-publish-action@v1` resolving to `e527dd06c971596b2020d682258fbe50bef62411` (v1.0.7)
and `actions/checkout@v4` to `11d5960a326750d5838078e36cf38b85af677262` (v4.4.0), in both the build and
register jobs. Those logs expire, so this sentence is the durable record.

`tier` and `license` are display metadata set by registry maintainers. No install or verification decision reads
them. `index/ci/validate_entries.py` (run on every pull request and before every signing) checks entry files
against the schema, allows only `ConduitIO` and `conduitio-labs` repositories, ties each entry's identity pattern
to that repository's `publish.yml` at a tag and its URLs to that repository's releases, and refuses two connectors
with the same plugin spec name (`index/ci/spec-names.json`). `index/ci/check_spec_names.py` (every pull request)
checks each recorded spec name against the connector's source at every listed release tag.
