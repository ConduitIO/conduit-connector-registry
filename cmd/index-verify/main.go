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

// index-verify verifies index/index.json's root signature exactly as the
// Conduit client does (index.Verify) against the pinned ceremony root key,
// then writes the signed payload's connector and processor entries as
//
//	{"connectors/<name>.json": <entry>, "processors/<name>.json": <entry>}
//
// which index/ci/check_append_only.py --base-json reads as its base. That base
// is what clients trust today, so nothing in git history (commit authors,
// subjects, clone depth) can choose it: a forged "root-sign" commit does not
// change which payload carries a valid signature.
//
// root.pub.pem is a byte-identical copy of
// ConduitIO/conduit cmd/conduit/root/connectors/trustanchors/root.pub.pem,
// the key released Conduit builds verify the served index with. A root key
// rotation updates both. Any failure exits non-zero and writes nothing.
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/conduitio/conduit/pkg/registry/index"
)

//go:embed root.pub.pem
var pinnedRoot []byte

func main() {
	in := flag.String("in", "index/index.json", "signed index envelope to verify")
	out := flag.String("out", "", "file to write the signed entries to (required)")
	rootPEM := flag.String("root-pub", "", "PEM root public key to verify with instead of the pinned one (tests only)")
	flag.Parse()
	if err := run(*in, *out, *rootPEM); err != nil {
		fmt.Fprintln(os.Stderr, "::error::index-verify: "+err.Error())
		os.Exit(1)
	}
}

func run(in, out, rootPEMPath string) error {
	if out == "" {
		return errors.New("-out is required")
	}
	keyPEM := pinnedRoot
	if rootPEMPath != "" {
		b, err := os.ReadFile(rootPEMPath)
		if err != nil {
			return err
		}
		keyPEM = b
	}
	raw, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	entries, err := signedEntries(raw, keyPEM)
	if err != nil {
		return err
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return os.WriteFile(out, b, 0o644)
}

// signedEntries verifies raw against the root key in keyPEM and returns the
// payload's entries keyed by their source path. Only a root signature counts:
// no last-verified content hash is passed, so a freshness signature alone can
// never verify (the same rule a first-time client applies).
func signedEntries(raw, keyPEM []byte) (map[string]json.RawMessage, error) {
	pub, err := parseEd25519PEM(keyPEM)
	if err != nil {
		return nil, err
	}
	keyID, err := index.KeyID(pub)
	if err != nil {
		return nil, err
	}
	anchors := index.TrustAnchors{Roots: map[string]ed25519.PublicKey{keyID: pub}}
	v, err := index.Verify(raw, anchors, "")
	if err != nil {
		return nil, fmt.Errorf("index/index.json does not verify against root key %s: %w", keyID, err)
	}
	if !v.RootVerified {
		return nil, errors.New("index/index.json is not root-verified")
	}

	// The entries are taken from the raw payload, not the typed one, so
	// fields the Go types do not model (tier, license, ...) are compared too.
	// index.Verify already rejected duplicate keys and checked the signature
	// over exactly this payload.
	var env struct {
		Payload struct {
			Connectors []json.RawMessage `json:"connectors"`
			Processors []json.RawMessage `json:"processors"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	for dir, list := range map[string][]json.RawMessage{"connectors": env.Payload.Connectors, "processors": env.Payload.Processors} {
		for i, e := range list {
			var named struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(e, &named); err != nil || named.Name == "" {
				return nil, fmt.Errorf("payload.%s[%d] has no name", dir, i)
			}
			key := dir + "/" + named.Name + ".json"
			if _, dup := out[key]; dup {
				return nil, fmt.Errorf("payload.%s lists %q twice", dir, named.Name)
			}
			out[key] = e
		}
	}
	if len(out) == 0 {
		return nil, errors.New("signed payload has no entries")
	}
	return out, nil
}

func parseEd25519PEM(b []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("root key: no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("root key: %w", err)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("root key is not ed25519")
	}
	return pub, nil
}
