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
	"strconv"
	"strings"
	"testing"
	"time"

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

// serve starts a TLS server answering every request with status and body and
// returns its URL and a client that trusts its certificate.
func serve(t *testing.T, status int, body []byte) (string, *http.Client) {
	t.Helper()
	return serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
}

func serveFunc(t *testing.T, h http.HandlerFunc) (string, *http.Client) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, srv.Client()
}

func runWith(t *testing.T, in, url string, client *http.Client) error {
	t.Helper()
	dir := t.TempDir()
	err := run(config{
		in: in, out: filepath.Join(dir, "signed.json"), publishedURL: url,
		publishedOut: filepath.Join(dir, "published.json"), httpClient: client,
	})
	if err != nil {
		// Fail closed: a refused run leaves nothing a later step could use as a base.
		for _, f := range []string{"signed.json", "published.json"} {
			if _, statErr := os.Stat(filepath.Join(dir, f)); statErr == nil {
				t.Fatalf("run failed (%v) but wrote %s", err, f)
			}
		}
	}
	return err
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
	u, c := serve(t, 200, v25)
	err = runWith(t, "testdata/index-v23-51ed9b7.json", u, c)
	if err == nil || !strings.Contains(err.Error(), "older than the published 25") {
		t.Fatalf("expected the replayed v23 envelope to be refused, got %v", err)
	}
}

func TestRun_AcceptsCurrentOrNewer(t *testing.T) {
	v23, _ := os.ReadFile("testdata/index-v23-51ed9b7.json")
	v25, _ := os.ReadFile("testdata/index-v25-be25789.json")
	u, c := serve(t, 200, v25)
	if err := runWith(t, "testdata/index-v25-be25789.json", u, c); err != nil {
		t.Fatalf("same envelope: %v", err)
	}
	// Signed but not yet deployed: local is ahead of the CDN.
	u, c = serve(t, 200, v23)
	if err := runWith(t, "testdata/index-v25-be25789.json", u, c); err != nil {
		t.Fatalf("local newer than published: %v", err)
	}
}

func TestRun_FailsClosedOnPublishedProblems(t *testing.T) {
	v25, _ := os.ReadFile("testdata/index-v25-be25789.json")
	tampered := bytes.Replace(v25, []byte(`"deprecated": true`), []byte(`"deprecated": false`), 1)
	if bytes.Equal(tampered, v25) {
		t.Fatal("fixture edit did not apply")
	}
	type tc struct {
		url    string
		client *http.Client
	}
	cases := map[string]tc{}
	add := func(name string, status int, body []byte) {
		u, c := serve(t, status, body)
		cases[name] = tc{u, c}
	}
	add("http 500", 500, v25)
	add("not signed", 200, []byte(`{"payload":{},"signatures":[]}`))
	add("tampered", 200, tampered)
	cases["unreachable"] = tc{"https://127.0.0.1:1/index.json", http.DefaultClient}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := runWith(t, "testdata/index-v25-be25789.json", c.url, c.client); err == nil {
				t.Fatal("expected a failure")
			}
		})
	}
}

// --- fetch hardening ---------------------------------------------------------

const okBody = `{"payload":{},"signatures":[]}`

func jsonHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func TestFetch_AcceptsAnOrdinaryResponse(t *testing.T) {
	var gotCache, gotAccept string
	u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
		gotCache, gotAccept = r.Header.Get("Cache-Control"), r.Header.Get("Accept")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(okBody))
	})
	b, err := fetch(c, u+"/index.json")
	if err != nil || string(b) != okBody {
		t.Fatalf("got %q, %v", b, err)
	}
	if gotCache != "no-cache" || gotAccept != "application/json" {
		t.Fatalf("headers: Cache-Control %q Accept %q", gotCache, gotAccept)
	}
}

func TestFetch_RefusesNonHTTPSURL(t *testing.T) {
	srv := httptest.NewServer(jsonHandler(okBody)) // plain http
	t.Cleanup(srv.Close)
	for _, u := range []string{srv.URL + "/index.json", "ftp://example.com/index.json", "file:///etc/passwd", "//example.com/x", "index.json", ""} {
		if _, err := fetch(srv.Client(), u); err == nil {
			t.Fatalf("%q must be refused", u)
		}
	}
}

func TestFetch_RefusesUntrustedCertificate(t *testing.T) {
	u, _ := serveFunc(t, jsonHandler(okBody))
	// The default client does not trust the test server's CA: TLS must fail,
	// never fall back to plain http or skip verification.
	if _, err := fetch(&http.Client{}, u+"/index.json"); err == nil {
		t.Fatal("an unverifiable certificate must be refused")
	}
}

func TestFetch_Redirects(t *testing.T) {
	other, _ := serveFunc(t, jsonHandler(okBody))
	plain := httptest.NewServer(jsonHandler(okBody))
	t.Cleanup(plain.Close)

	t.Run("same host is followed", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/index.json", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/v2/index.json", http.StatusMovedPermanently)
		})
		mux.HandleFunc("/v2/index.json", jsonHandler(okBody))
		u, c := serveFunc(t, mux.ServeHTTP)
		if _, err := fetch(c, u+"/index.json"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("another host is refused", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.com/index.json", http.StatusFound)
		})
		_, err := fetch(c, u+"/index.json")
		if err == nil || !strings.Contains(err.Error(), "expected host") {
			t.Fatalf("expected a host refusal, got %v", err)
		}
	})
	t.Run("other port is another origin", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other+"/index.json", http.StatusFound)
		})
		if _, err := fetch(c, u+"/index.json"); err == nil {
			t.Fatal("a different port is a different origin")
		}
	})
	t.Run("downgrade to http is refused", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+"/index.json", http.StatusFound)
		})
		_, err := fetch(c, u+"/index.json")
		if err == nil || !strings.Contains(err.Error(), "non-https") {
			t.Fatalf("expected a non-https refusal, got %v", err)
		}
	})
	t.Run("a redirect chain is bounded", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
		})
		_, err := fetch(c, u+"/a")
		if err == nil || !strings.Contains(err.Error(), "redirects") {
			t.Fatalf("expected a redirect limit, got %v", err)
		}
	})
}

func TestFetch_RefusesAnythingButHTTP200(t *testing.T) {
	for _, status := range []int{201, 202, 204, 206, 304, 400, 403, 404, 429, 500, 503} {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if status != 204 && status != 304 {
				_, _ = w.Write([]byte(okBody))
			}
		})
		if _, err := fetch(c, u); err == nil {
			t.Fatalf("HTTP %d must be refused", status)
		}
	}
}

func TestFetch_RefusesContentTypeSurprises(t *testing.T) {
	for name, ct := range map[string]string{
		"html":         "text/html; charset=utf-8",
		"plain":        "text/plain",
		"octet-stream": "application/octet-stream",
		"json-ld":      "application/ld+json",
		"missing":      "",
		"garbage":      "application/json; charset",
		"multipart":    "multipart/form-data; boundary=x",
	} {
		t.Run(name, func(t *testing.T) {
			u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header()["Content-Type"] = nil // stop Go sniffing one in
				if ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				_, _ = w.Write([]byte(okBody))
			})
			if _, err := fetch(c, u); err == nil {
				t.Fatalf("Content-Type %q must be refused", ct)
			}
		})
	}
}

func TestFetch_BoundsTheSize(t *testing.T) {
	t.Run("declared too large", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(maxIndexBytes+1))
			w.WriteHeader(200)
		})
		if _, err := fetch(c, u); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("chunked, no declared length, too large", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			chunk := bytes.Repeat([]byte(" "), 1<<20)
			for i := 0; i < maxIndexBytes/len(chunk)+2; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		})
		if _, err := fetch(c, u); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestFetch_RefusesTruncatedAndUnparseableBodies(t *testing.T) {
	t.Run("connection cut before Content-Length", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(okBody)+100))
			_, _ = w.Write([]byte(okBody))
			// Returning with fewer bytes than declared makes the server drop the connection.
		})
		if _, err := fetch(c, u); err == nil {
			t.Fatal("a truncated transfer must be refused")
		}
	})
	t.Run("chunked body cut mid-stream", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"payload":{},"sig`))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler) // abort the chunked stream without a terminating chunk
		})
		if _, err := fetch(c, u); err == nil {
			t.Fatal("a cut chunked body must be refused")
		}
	})
	for name, body := range map[string]string{
		"empty":            "",
		"cut-off JSON":     `{"payload":{},"signatures":[`,
		"not JSON":         "<html>captive portal</html>",
		"trailing data":    okBody + `{"payload":{}}`,
		"trailing garbage": okBody + "garbage",
		"whitespace only":  "  \n",
	} {
		t.Run(name, func(t *testing.T) {
			u, c := serveFunc(t, jsonHandler(body))
			if _, err := fetch(c, u); err == nil {
				t.Fatalf("body %q must be refused", body)
			}
		})
	}
}

func TestFetch_BoundsTheTime(t *testing.T) {
	old := fetchTimeout
	fetchTimeout = 300 * time.Millisecond
	t.Cleanup(func() { fetchTimeout = old })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	t.Run("no response headers", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		})
		start := time.Now()
		if _, err := fetch(c, u); err == nil || time.Since(start) > 5*time.Second {
			t.Fatalf("got %v after %v", err, time.Since(start))
		}
	})
	t.Run("body that drips forever", func(t *testing.T) {
		u, c := serveFunc(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(" "))
			w.(http.Flusher).Flush()
			for {
				select {
				case <-release:
					return
				case <-r.Context().Done():
					return
				case <-time.After(50 * time.Millisecond):
					if _, err := w.Write([]byte(" ")); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				}
			}
		})
		start := time.Now()
		if _, err := fetch(c, u); err == nil || time.Since(start) > 5*time.Second {
			t.Fatalf("got %v after %v", err, time.Since(start))
		}
	})
}

// A failed fetch must fail the whole run; there is no "no published index, so
// anything goes" path.
func TestRun_NoFallbackWhenTheFetchFails(t *testing.T) {
	v25, _ := os.ReadFile("testdata/index-v25-be25789.json")
	plain := httptest.NewServer(jsonHandler(string(v25)))
	t.Cleanup(plain.Close)
	other, _ := serve(t, 200, v25)
	redirect, rc := serveFunc(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other, http.StatusFound) })
	for name, c := range map[string]struct {
		url    string
		client *http.Client
	}{
		"plain http": {plain.URL, plain.Client()},
		"empty url":  {"", http.DefaultClient},
		"cross-host": {redirect, rc},
	} {
		t.Run(name, func(t *testing.T) {
			if err := runWith(t, "testdata/index-v25-be25789.json", c.url, c.client); err == nil {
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
