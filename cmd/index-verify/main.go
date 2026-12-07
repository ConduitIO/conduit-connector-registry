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
// A valid signature is not enough: every envelope ever signed still
// verifies, so a pushed-back older index.json would move the base to before a
// yank. index-verify therefore also fetches the published index
// (-published-url, https://registry.conduitdata.io/index.json, the high-water
// mark clients have seen), verifies it with the same key, refuses when the
// local signed index.version is lower, or equal with a different payload, and
// writes the published entries to -published-out as a second base. The fetch
// is hardened (https only, redirects only to the same host, HTTP 200,
// application/json, bounded size and time, complete and parseable); any
// failure of it or of the verification fails the run and writes nothing: a
// human decides, not a fallback to "no published index".
//
// root.pub.pem is a byte-identical copy of
// ConduitIO/conduit cmd/conduit/root/connectors/trustanchors/root.pub.pem,
// the key released Conduit builds verify the served index with. A root key
// rotation updates both. Any failure exits non-zero and writes nothing.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/conduitio/conduit/pkg/registry/index"
)

//go:embed root.pub.pem
var pinnedRoot []byte

const (
	// maxIndexBytes bounds the published index download (it is ~300 KB today).
	maxIndexBytes = 8 << 20
	maxRedirects  = 3
)

// fetchTimeout bounds the whole fetch: connect, TLS, headers and body. A var
// so a test can shorten it.
var fetchTimeout = 30 * time.Second

type config struct {
	in, out, rootPEMPath       string
	publishedURL, publishedOut string
	publishedIndexOut          string
	httpClient                 *http.Client
}

func main() {
	var c config
	flag.StringVar(&c.in, "in", "index/index.json", "signed index envelope to verify")
	flag.StringVar(&c.out, "out", "", "file to write the signed entries to (required)")
	flag.StringVar(&c.rootPEMPath, "root-pub", "", "PEM root public key to verify with instead of the pinned one (tests only)")
	flag.StringVar(&c.publishedURL, "published-url", "https://registry.conduitdata.io/index.json", "published index to compare versions with")
	flag.StringVar(&c.publishedOut, "published-out", "", "file to write the published index's signed entries to (required)")
	flag.StringVar(&c.publishedIndexOut, "published-index-out", "", "optional file to write the verified published index envelope to")
	flag.Parse()
	c.httpClient = &http.Client{}
	if err := run(c); err != nil {
		fmt.Fprintln(os.Stderr, "::error::index-verify: "+err.Error())
		os.Exit(1)
	}
}

func run(c config) error {
	if c.out == "" || c.publishedOut == "" {
		return errors.New("-out and -published-out are required")
	}
	in, out, rootPEMPath := c.in, c.out, c.rootPEMPath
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
	published, err := fetch(c.httpClient, c.publishedURL)
	if err != nil {
		return fmt.Errorf("fetching the published index %s: %w", c.publishedURL, err)
	}
	publishedEntries, err := signedEntries(published, keyPEM)
	if err != nil {
		return fmt.Errorf("published index %s: %w", c.publishedURL, err)
	}
	if _, err := notOlder(raw, published); err != nil {
		return err
	}
	if err := writeJSON(out, entries); err != nil {
		return err
	}
	if err := writeJSON(c.publishedOut, publishedEntries); err != nil {
		return err
	}
	if c.publishedIndexOut != "" {
		// check_append_only.py finds the commit that signed this exact payload.
		return os.WriteFile(c.publishedIndexOut, published, 0o644)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// fetch downloads the published index. It fails closed on every error: the
// caller treats any error as a refusal, never as "no published index".
//
//   - the URL must be https, and so must every redirect target;
//   - a redirect may only stay on the host of the original URL (the expected
//     host), at most maxRedirects times;
//   - only HTTP 200 counts (no 206, 204, 3xx left unfollowed, 304);
//   - the media type must be application/json;
//   - the body is at most maxIndexBytes, must match Content-Length when the
//     server sent one (a truncated transfer is a refusal), and must be exactly
//     one JSON document;
//   - the whole request, headers and body, is bounded by fetchTimeout.
//
// client supplies the transport (tests pass one that trusts a test CA); its
// CheckRedirect and Timeout are replaced by the rules above.
func fetch(client *http.Client, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("%q is not an https URL", rawURL)
	}
	host := u.Host
	c := *client
	c.Timeout = fetchTimeout
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return fmt.Errorf("more than %d redirects", maxRedirects)
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("redirect to non-https %s", req.URL.Redacted())
		}
		if req.URL.Host != host {
			return fmt.Errorf("redirect to %s, not the expected host %s", req.URL.Host, host)
		}
		return nil
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	// A stale CDN copy can only lower the high-water mark; ask for a fresh one.
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.Request == nil || resp.Request.URL.Scheme != "https" || resp.Request.URL.Host != host {
		return nil, errors.New("response did not come from the expected https host")
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return nil, fmt.Errorf("Content-Type %q is not application/json", resp.Header.Get("Content-Type"))
	}
	if resp.ContentLength > maxIndexBytes {
		return nil, fmt.Errorf("Content-Length %d is larger than %d bytes", resp.ContentLength, maxIndexBytes)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxIndexBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading the body: %w", err)
	}
	if len(b) > maxIndexBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxIndexBytes)
	}
	if resp.ContentLength >= 0 && int64(len(b)) != resp.ContentLength {
		return nil, fmt.Errorf("truncated: read %d bytes of Content-Length %d", len(b), resp.ContentLength)
	}
	if len(b) == 0 {
		return nil, errors.New("empty body")
	}
	// One JSON document, nothing after it. index.Verify parses it again; this
	// turns a cut-off or padded body into a fetch error with a clear cause.
	dec := json.NewDecoder(bytes.NewReader(b))
	var doc json.RawMessage
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("body is not valid JSON (truncated?): %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("body has data after the JSON document")
	}
	return b, nil
}

// notOlder refuses a local signed index older than the published one, or at
// the same index.version with a different payload (a replayed or forked
// envelope). Both are already root-verified. It returns the published version.
func notOlder(local, published []byte) (int64, error) {
	lv, lp, err := versionAndPayload(local)
	if err != nil {
		return 0, fmt.Errorf("index/index.json: %w", err)
	}
	pv, pp, err := versionAndPayload(published)
	if err != nil {
		return 0, fmt.Errorf("published index: %w", err)
	}
	if lv < pv {
		return 0, fmt.Errorf("index/index.json is signed index.version %d, older than the published %d: "+
			"an older signed envelope was put back, refusing to use it as the base", lv, pv)
	}
	if lv == pv && !bytes.Equal(lp, pp) {
		return 0, fmt.Errorf("index/index.json and the published index are both index.version %d but their payloads differ", lv)
	}
	return pv, nil
}

func versionAndPayload(raw []byte) (int64, []byte, error) {
	var env struct {
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, nil, err
	}
	var p struct {
		Index struct {
			Version *int64 `json:"version"`
		} `json:"index"`
	}
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return 0, nil, err
	}
	if p.Index.Version == nil {
		return 0, nil, errors.New("payload has no index.version")
	}
	canonical, err := index.Canonicalize(env.Payload)
	if err != nil {
		return 0, nil, err
	}
	return *p.Index.Version, canonical, nil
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
