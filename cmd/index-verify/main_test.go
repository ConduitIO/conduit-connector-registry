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
	"os"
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
