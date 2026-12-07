// Copyright © 2026 Meroxa, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conduitio/conduit/pkg/registry/index"
)

const payload = `{"schemaVersion":1,"index":{"version":3,"timestamp":"2026-12-06T00:00:00Z"},` +
	`"connectors":[{"name":"kafka","repository":"https://github.com/ConduitIO/conduit-connector-kafka",` +
	`"publisher":{"expectedOIDCIssuer":"https://token.actions.githubusercontent.com","expectedIdentityPattern":"^x$"},` +
	`"tier":"certified","versions":[{"version":"v0.14.1","minConduitVersion":"0.15.0","minProtocolVersion":"0.9.0",` +
	`"artifacts":[],"deprecated":true,"yanked":{"reason":"r","yankedAt":"2026-12-06T00:00:00Z"}}]}]}`

func keyPair(t *testing.T) (ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func envelope(t *testing.T, priv ed25519.PrivateKey, role, body string) []byte {
	t.Helper()
	canonical, err := index.Canonicalize([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := index.KeyID(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"payload":` + body + `,"signatures":[{"role":"` + role + `","keyId":"` + keyID +
		`","algorithm":"ed25519","signature":"` + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical)) + `"}]}`)
}

func TestSignedEntries_ReturnsRawSignedEntries(t *testing.T) {
	priv, pub := keyPair(t)
	got, err := signedEntries(envelope(t, priv, "root", payload), pub)
	if err != nil {
		t.Fatal(err)
	}
	var kafka map[string]any
	if err := json.Unmarshal(got["connectors/kafka.json"], &kafka); err != nil {
		t.Fatal(err)
	}
	// tier is not in the Go types; it must still reach the comparison.
	if kafka["tier"] != "certified" || !strings.Contains(string(got["connectors/kafka.json"]), `"yanked"`) {
		t.Fatalf("entry lost fields: %s", got["connectors/kafka.json"])
	}
}

func TestSignedEntries_RefusesTamperedPayload(t *testing.T) {
	priv, pub := keyPair(t)
	env := envelope(t, priv, "root", payload)
	env = bytes.Replace(env, []byte(`"deprecated":true`), []byte(`"deprecated":false`), 1)
	if _, err := signedEntries(env, pub); err == nil {
		t.Fatal("a payload changed after signing must not verify")
	}
}

func TestSignedEntries_RefusesOtherKey(t *testing.T) {
	priv, _ := keyPair(t)
	_, otherPub := keyPair(t)
	if _, err := signedEntries(envelope(t, priv, "root", payload), otherPub); err == nil {
		t.Fatal("an index signed by another key must not verify")
	}
}

func TestSignedEntries_RefusesFreshnessOnly(t *testing.T) {
	priv, pub := keyPair(t)
	if _, err := signedEntries(envelope(t, priv, "freshness", payload), pub); err == nil {
		t.Fatal("a freshness-only signature must not verify")
	}
}

func TestSignedEntries_RefusesDuplicateNames(t *testing.T) {
	priv, pub := keyPair(t)
	dup := strings.Replace(payload, `"connectors":[`, `"connectors":[{"name":"kafka","versions":[]},`, 1)
	if _, err := signedEntries(envelope(t, priv, "root", dup), pub); err == nil {
		t.Fatal("a payload listing a connector twice must be refused")
	}
}

// The pinned key is the one the live index is signed with.
func TestPinnedRootSignsTheLiveIndex(t *testing.T) {
	raw, err := os.ReadFile("../../index/index.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signedEntries(raw, pinnedRoot); err != nil {
		t.Fatalf("index/index.json does not verify with the pinned root key: %v", err)
	}
}

func serve(t *testing.T, status int, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func runWith(t *testing.T, in, url string) error {
	t.Helper()
	dir := t.TempDir()
	return run(config{
		in: in, out: filepath.Join(dir, "signed.json"), publishedURL: url,
		publishedOut: filepath.Join(dir, "published.json"), httpClient: http.DefaultClient,
	})
}

// TestRun_RefusesReplayedOlderEnvelope is the #130 review's replay: main's
// signed index (version 25, kafka v0.14.1-v0.18.0 yanked) is published, and
// index/index.json is put back to 51ed9b7's validly signed version 23 from
// before the yanks. Both verify with the pinned key; the older one must not
// become the base.
func TestRun_RefusesReplayedOlderEnvelope(t *testing.T) {
	v25, err := os.ReadFile("testdata/index-v25-be25789.json")
	if err != nil {
		t.Fatal(err)
	}
	err = runWith(t, "testdata/index-v23-51ed9b7.json", serve(t, 200, v25))
	if err == nil || !strings.Contains(err.Error(), "older than the published 25") {
		t.Fatalf("expected the replayed v23 envelope to be refused, got %v", err)
	}
}

func TestRun_AcceptsCurrentOrNewer(t *testing.T) {
	v23, _ := os.ReadFile("testdata/index-v23-51ed9b7.json")
	v25, _ := os.ReadFile("testdata/index-v25-be25789.json")
	if err := runWith(t, "testdata/index-v25-be25789.json", serve(t, 200, v25)); err != nil {
		t.Fatalf("same envelope: %v", err)
	}
	// Signed but not yet deployed: local is ahead of the CDN.
	if err := runWith(t, "testdata/index-v25-be25789.json", serve(t, 200, v23)); err != nil {
		t.Fatalf("local newer than published: %v", err)
	}
}

func TestRun_FailsClosedOnPublishedProblems(t *testing.T) {
	v25, _ := os.ReadFile("testdata/index-v25-be25789.json")
	tampered := bytes.Replace(v25, []byte(`"deprecated": true`), []byte(`"deprecated": false`), 1)
	if bytes.Equal(tampered, v25) {
		t.Fatal("fixture edit did not apply")
	}
	for name, url := range map[string]string{
		"http 500":    serve(t, 500, v25),
		"unreachable": "http://127.0.0.1:1/index.json",
		"not signed":  serve(t, 200, []byte(`{"payload":{},"signatures":[]}`)),
		"tampered":    serve(t, 200, tampered),
	} {
		t.Run(name, func(t *testing.T) {
			if err := runWith(t, "testdata/index-v25-be25789.json", url); err == nil {
				t.Fatal("expected a failure")
			}
		})
	}
}

func TestNotOlder_SameVersionDifferentPayload(t *testing.T) {
	priv, _ := keyPair(t)
	a := envelope(t, priv, "root", payload)
	b := envelope(t, priv, "root", strings.Replace(payload, `"tier":"certified"`, `"tier":"community"`, 1))
	if _, err := notOlder(a, b); err == nil || !strings.Contains(err.Error(), "payloads differ") {
		t.Fatalf("expected a refusal, got %v", err)
	}
	if _, err := notOlder(a, a); err != nil {
		t.Fatalf("identical envelopes: %v", err)
	}
}
