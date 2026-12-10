#!/usr/bin/env bash
# Runs check-identity-patterns against each conduit ref in conduit-refs.txt (the
# conduit versions this registry must stay verifiable on; `main` is resolved at
# run time). Each ref builds in a scratch module, so go.mod here is untouched.
#
# Fails closed: an empty ref list, a ref that cannot be resolved or built, or a
# failing pattern is a failure. A negative control runs against every ref too:
# an entry whose pattern is the alternation form that broke mongo and redis
# verification must be REJECTED, or the check is not testing anything.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
refs=$(grep -v '^[[:space:]]*\(#\|$\)' "$here/conduit-refs.txt" || true)
[ -n "$refs" ] || { echo "::error::no conduit refs listed"; exit 1; }

neg=$(mktemp -d)
mkdir -p "$neg/connectors" "$neg/processors"
cat > "$neg/connectors/bad.json" <<'JSON'
{"name":"bad","publisher":{"expectedIdentityPattern":"^https://github\\.com/(?:ConduitIO/conduit-connector-bad/\\.github/workflows/publish\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+|conduitio-labs/conduit-connector-bad/\\.github/workflows/publish\\.yml@refs/tags/v0\\.3\\.1)$"}}
JSON

rc=0
for ref in $refs; do
  tmp=$(mktemp -d)
  mkdir -p "$tmp/cmd/check-identity-patterns"
  cp "$here/main.go" "$tmp/cmd/check-identity-patterns/"
  (
    cd "$tmp"
    go mod init checkpatterns >/dev/null 2>&1
    go get "github.com/conduitio/conduit@$ref" >/dev/null 2>&1
    go build -o chk ./cmd/check-identity-patterns
    echo "== conduit $ref"
    ./chk "$root/index"
    if ./chk "$neg" >/dev/null 2>&1; then
      echo "::error::negative control passed: the alternation pattern was accepted"; exit 1
    fi
    echo "negative control (alternation pattern) rejected"
  ) || { echo "::error::identity pattern check failed against conduit $ref"; rc=1; }
  rm -rf "$tmp"
done
rm -rf "$neg"
exit $rc
