// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

func fragment(r *http.Request) *http.Request {
	r.Header.Set("HX-Request", "true")
	r.Header.Set("HX-Target", "workspace")
	return r
}
func TestManualReloadEquivalentAndPreservesSelection(t *testing.T) {
	h, token, calls := fixture(t)
	s, _ := signIn(t, h, token)
	next := serve(h, request(h, "GET", "/networks", "", s)).Body.String()
	nextStart := strings.Index(next, `href="/networks?cursor=`) + len(`href="`)
	if nextStart < len(`href="`) {
		t.Fatal("cursor fixture missing")
	}
	nextEnd := strings.Index(next[nextStart:], `"`) + nextStart
	cursorPath := next[nextStart:nextEnd]
	for _, path := range []string{cursorPath, "/", "/networks?generation=" + strings.Repeat("a", 32) + ".1&limit=1", "/networks/routes", "/traffic", "/access", "/system", "/vpn"} {
		full := serve(h, request(h, "GET", path, "", s))
		before := calls.Load()
		part := serve(h, fragment(request(h, "GET", path, "", s)))
		text := full.Body.String()
		start := strings.Index(text, `<main id="workspace"`)
		end := strings.Index(text, `</main>`) + len(`</main>`)
		if start < 0 || end < start || part.Body.String() != text[start:end] || part.Code != full.Code || part.Header().Get("X-Arxwall-Fragment") != "workspace" {
			t.Fatalf("fragment/full mismatch: %s", path)
		}
		if calls.Load()-before > 1 || strings.Contains(part.Body.String(), "<script") || !strings.Contains(part.Body.String(), `id="reload-view"`) {
			t.Fatal("unexpected operation or shell")
		}
		if !strings.Contains(part.Body.String(), `href="`+strings.ReplaceAll(path, "&", "&amp;")+`" hx-get="`) {
			t.Fatal("selection changed")
		}
	}
	// A history selection must keep both name and generation, including on expiry.
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		if resource != "history" || q.Get("interface") != "em0" || q.Get("generation") != strings.Repeat("b", 32)+".1" {
			t.Fatal("history selection changed")
		}
		return backend.Document{}, backend.Failure{Code: "generation_expired"}
	})
	path := "/traffic?interface=em0&generation=" + strings.Repeat("b", 32) + ".1"
	w := serve(h, fragment(request(h, "GET", path, "", s)))
	if w.Code != 410 || strings.Contains(w.Body.String(), "<svg") || !strings.Contains(w.Body.String(), `href="/traffic?interface=em0"`) {
		t.Fatal("expiry fallback")
	}
}
func TestReloadErrorsAndHeadersDoNotGrantAuthority(t *testing.T) {
	h, token, calls := fixture(t)
	w := serve(h, fragment(request(h, "GET", "/networks", "")))
	if w.Code != 401 || w.Header().Get("HX-Redirect") != "/login" || w.Body.Len() != 0 || calls.Load() != 0 {
		t.Fatal("fragment requires authentication")
	}
	s, _ := signIn(t, h, token)
	for _, code := range []string{"generation_expired", "interface_not_observed", "observation_pending", "unauthorized", "invalid_query", "not_implemented", "other"} {
		h.backend = readerFunc(func(context.Context, string, url.Values) (backend.Document, error) {
			calls.Add(1)
			return backend.Document{}, backend.Failure{Code: code}
		})
		w := serve(h, fragment(request(h, "GET", "/access", "", s)))
		if w.Header().Get("X-Arxwall-Fragment") != "workspace" || !strings.Contains(w.Body.String(), code) || strings.Contains(w.Body.String(), "<table>") {
			t.Fatalf("error did not replace facts: %s", code)
		}
	}
	before := calls.Load()
	for _, r := range []*http.Request{fragment(request(h, "GET", "/traffic?interface="+strings.Repeat("é", 100), "", s)), fragment(request(h, "GET", "/networks?bad=1", "", s)), fragment(request(h, "GET", "/networks", "", s))} {
		if r.URL.RawQuery == "" {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		w := serve(h, r)
		if w.Code != 400 && w.Code != 403 {
			t.Fatal("forged HX bypass")
		}
		if w.Header().Get("X-Arxwall-Fragment") != "" {
			t.Fatal("unqualified refusal swapped")
		}
	}
	if calls.Load() != before {
		t.Fatal("boundary performed backend call")
	}
	for _, mutate := range []func(*http.Request){func(r *http.Request) { r.Header.Add("HX-Request", "true") }, func(r *http.Request) { r.Header.Set("HX-Target", "other") }, func(r *http.Request) { r.Header.Set("HX-Request", "false") }} {
		r := fragment(request(h, "GET", "/access", "", s))
		mutate(r)
		w := serve(h, r)
		if !strings.Contains(w.Body.String(), "<!doctype html>") || w.Header().Get("X-Arxwall-Fragment") != "" {
			t.Fatal("ambiguous representation")
		}
	}
}
func TestPinnedAssetsAndRestrictiveEnhancement(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	w := serve(h, request(h, "GET", "/", "", s))
	body := w.Body.String()
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'; connect-src 'self'") || strings.Contains(csp, "unsafe-") {
		t.Fatal("script/connection authority broadened")
	}
	for _, setting := range []string{`"allowEval":false`, `"allowScriptTags":false`, `"includeIndicatorStyles":false`, `"historyCacheSize":0`, `"selfRequestsOnly":true`} {
		if !strings.Contains(body, setting) {
			t.Fatal("missing restrictive HTMX config")
		}
	}
	if strings.Contains(serve(h, request(h, "GET", "/login", "")).Body.String(), "<script") {
		t.Fatal("sign-in needs scripts")
	}
	for _, path := range []string{"/assets/console.js", "/assets/htmx.min.js"} {
		w := serve(h, request(h, "GET", path, ""))
		if w.Code != 200 || w.Header().Get("Content-Type") != "text/javascript; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("asset response")
		}
		if serve(h, request(h, "GET", path+"?v=1", "")).Code != 400 || serve(h, request(h, "POST", path, "")).Code != 400 {
			t.Fatal("asset boundary")
		}
		if path == "/assets/htmx.min.js" {
			sum := sha256.Sum256(w.Body.Bytes())
			if hex.EncodeToString(sum[:]) != "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717" {
				t.Fatal("upstream asset changed")
			}
		}
	}
}

// Opt-in, disposable synthetic browser fixture: no native reads or credentials in output.
func TestReloadBrowserPreview(t *testing.T) {
	if os.Getenv("ARXWALL_RELOAD_PREVIEW") != "1" {
		t.Skip("manual isolated preview")
	}
	h, _, _ := fixture(t)
	var selected atomic.Int32
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		if q.Get("generation") != "" && selected.Add(1) > 1 {
			return backend.Document{}, backend.Failure{Code: "generation_expired"}
		}
		var d backend.Document
		if resource == "history" {
			json.Unmarshal(trafficVectors(t)["zero-delta"], &d)
		} else {
			return backend.Document{}, backend.Failure{Code: "observation_pending"}
		}
		return d, nil
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if h.asset(w, r) {
			return
		}
		h.page(w, r, session{csrf: "synthetic-no-authority"}, "")
	}))
	defer server.Close()
	fmt.Println("Synthetic preview:", server.URL)
	<-t.Context().Done()
}
