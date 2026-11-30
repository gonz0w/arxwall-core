// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

func consoleRuleVectors(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/pf-rules-v1-examples.json")
	var vectors []struct {
		Name     string
		Response json.RawMessage
	}
	if err != nil || json.Unmarshal(data, &vectors) != nil || len(vectors) != 6 {
		t.Fatal("public rule vectors")
	}
	out := map[string]json.RawMessage{}
	for _, v := range vectors {
		out[v.Name] = v.Response
	}
	return out
}

func ruleBackend(t *testing.T, h *handler, respond http.HandlerFunc) string {
	t.Helper()
	api := httptest.NewServer(respond)
	t.Cleanup(api.Close)
	directory := t.TempDir()
	if os.Chmod(directory, 0700) != nil {
		t.Fatal("private directory")
	}
	token, _ := privatefile.Random()
	if os.WriteFile(filepath.Join(directory, "management.token"), []byte(token+"\n"), 0600) != nil {
		t.Fatal("private credential")
	}
	c, err := backend.New(directory, strings.TrimPrefix(api.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	h.backend = c
	return token
}

func TestRuleBackendToHTMLAndReload(t *testing.T) {
	for name, data := range consoleRuleVectors(t) {
		t.Run(name, func(t *testing.T) {
			h, token, _ := fixture(t)
			s, _ := signIn(t, h, token)
			var calls atomic.Int32
			resource, path := "/api/v1/observations/current/pf-rules", "/access/rules?limit=1"
			if name == "summary" {
				resource, path = "/api/v1/observations/current", "/"
			}
			credential := ruleBackend(t, h, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != resource || r.Method != "GET" || r.Header.Get("Origin") != "" || r.Header.Get("HX-Request") != "" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
					t.Error("backend authority/operation")
				}
				if name != "summary" && r.URL.Query().Get("limit") != "1" {
					t.Error("page selection")
				}
				w.Header().Set("Content-Type", "application/json")
				if name == "unconfigured" {
					w.WriteHeader(501)
				}
				_, _ = w.Write(data)
			})
			full := serve(h, request(h, "GET", path, "", s))
			part := serve(h, fragment(request(h, "GET", path, "", s)))
			body := full.Body.String()
			start, end := strings.Index(body, `<main id="workspace"`), strings.Index(body, `</main>`)+len(`</main>`)
			if full.Code != 200 || part.Code != 200 || start < 0 || end < start || part.Body.String() != body[start:end] || calls.Load() != 2 {
				t.Fatal("single-read full/fragment parity")
			}
			for _, secret := range []string{token, credential, s.Value} {
				if strings.Contains(body, secret) {
					t.Fatal("credential exposed")
				}
			}
			if name == "summary" {
				for _, path := range []string{"PF labelled rules", "/access/rules?generation=01000000000000000000000000000000.1"} {
					if !strings.Contains(body, path) {
						t.Fatal("summary detail context")
					}
				}
				return
			}
			if !strings.Contains(body, `aria-label="Access views"`) || !strings.Contains(body, `href="/access" aria-current="page"`) {
				t.Fatal("Access navigation inactive")
			}
			if name == "unconfigured" {
				if !strings.Contains(body, "PF rule observations are not configured") || strings.Contains(body, "<table>") {
					t.Fatal("unconfigured became observation")
				}
				return
			}
			for _, phrase := range []string{"Only labelled rows", "Unlabelled rules and nested anchors", "not rates", "may change or repeat across reloads", "Latest attempt completed", "Facts completed", `aria-label="Labelled rule counters" tabindex="0"`} {
				if !strings.Contains(body, phrase) {
					t.Fatal("missing rule context", phrase)
				}
			}
			if name == "missing" {
				if !strings.Contains(body, "Rule facts unavailable. No zero totals are inferred") || strings.Contains(body, "No labelled rules returned") || strings.Contains(body, "main-labelled-only") {
					t.Fatal("missing became empty")
				}
			} else {
				if !strings.Contains(body, "main-labelled-only") {
					t.Fatal("scope lost")
				}
				if name == "empty" && !strings.Contains(body, "No labelled rules returned") {
					t.Fatal("empty became missing")
				}
				if name != "empty" {
					if strings.Count(body, "18446744073709551615") != 6 || strings.Contains(body, "<label>") || !strings.Contains(body, "&lt;label&gt;") || !strings.Contains(body, "/access/rules?cursor=") {
						t.Fatal("exact/escaped/paged facts lost")
					}
				}
				if name == "stale" && (!strings.Contains(body, "retained rule readings") || !strings.Contains(body, "timeout")) {
					t.Fatal("stale hidden")
				}
			}
		})
	}
}

func TestRuleCursorAndExpiryWithoutFallback(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	v := consoleRuleVectors(t)
	var d backend.Document
	_ = json.Unmarshal(v["precision-page"], &d)
	cursor := *d.Page.Next
	var calls atomic.Int32
	var expire atomic.Bool
	ruleBackend(t, h, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if expire.Load() {
			w.WriteHeader(410)
			fmt.Fprint(w, `{"version":1,"error":{"code":"generation_expired"}}`)
			return
		}
		if r.URL.Query().Get("cursor") == cursor {
			var row []map[string]any
			_ = json.Unmarshal(d.Page.Items, &row)
			row[0]["number"], row[0]["label"] = 4, "<label>" // duplicate label; different ordinal
			page := *d.Page
			page.Offset, page.Next = 1, nil
			page.Items, _ = json.Marshal(row)
			copy := d
			copy.Page = &page
			_ = json.NewEncoder(w).Encode(copy)
			return
		}
		_, _ = w.Write(v["precision-page"])
	})
	path := "/access/rules?generation=" + d.Observation.Generation + "&limit=1"
	w := serve(h, request(h, "GET", path, "", s))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `href="/access?generation=`+d.Observation.Generation+`"`) || !strings.Contains(w.Body.String(), "selected a retained observation") {
		t.Fatal("selection not preserved")
	}
	path = "/access/rules?cursor=" + cursor
	w = serve(h, request(h, "GET", path, "", s))
	if w.Code != 200 || !strings.Contains(w.Body.String(), ">4</th>") || !strings.Contains(w.Body.String(), "Offset 1") || strings.Contains(w.Body.String(), "Next page") {
		t.Fatal("pinned next page lost")
	}
	expire.Store(true)
	w = serve(h, fragment(request(h, "GET", path, "", s)))
	if w.Code != 410 || strings.Contains(w.Body.String(), "<table>") || strings.Contains(w.Body.String(), "18446744073709551615") || !strings.Contains(w.Body.String(), `href="/access/rules"`) || calls.Load() != 3 {
		t.Fatal("expiry retained or fell back")
	}
	before := calls.Load()
	for _, path := range []string{"/access/rules?limit=501", "/access/rules?cursor=x&limit=1", "/access/rules?generation=x", "/access/rules?limit=1&limit=2"} {
		if serve(h, fragment(request(h, "GET", path, "", s))).Code != 400 {
			t.Fatal("invalid selector accepted")
		}
	}
	if calls.Load() != before {
		t.Fatal("invalid selector reached backend")
	}
	if serve(h, fragment(request(h, "GET", "/access/rules", ""))).Code != 401 || calls.Load() != before {
		t.Fatal("unauthenticated rule read")
	}
	for _, failure := range []backend.Failure{{Status: 503, Code: "observation_pending"}, {Status: 401, Code: "unauthorized"}} {
		h.backend = readerFunc(func(context.Context, string, url.Values) (backend.Document, error) {
			return backend.Document{}, failure
		})
		w = serve(h, fragment(request(h, "GET", path, "", s)))
		if w.Code != 503 || strings.Contains(w.Body.String(), "<table>") {
			t.Fatal("failure retained facts")
		}
	}
}

func TestRuleUnknownStatusAndFreshnessEscaping(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	var v map[string]any
	_ = json.Unmarshal(consoleRuleVectors(t)["stale"], &v)
	section := v["section"].(map[string]any)
	section["state"], section["latest_status"] = "<script>future</script>", "<b>result</b>"
	section["attempt_started"], section["attempt_completed"] = "2026-10-08T00:00:10Z", "2026-10-08T00:00:11Z"
	data, _ := json.Marshal(v)
	ruleBackend(t, h, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	w := serve(h, request(h, "GET", "/access/rules?limit=1", "", s))
	body := w.Body.String()
	for _, phrase := range []string{"unfamiliar collection status", "&lt;script&gt;future&lt;/script&gt;", "&lt;b&gt;result&lt;/b&gt;", "2026-10-08 00:00:11 UTC", "2026-10-08 00:00:00 UTC"} {
		if !strings.Contains(body, phrase) {
			t.Fatal("unknown/interval evidence lost")
		}
	}
	if w.Code != 200 || strings.Contains(body, "<script>future") || strings.Contains(body, "<b>result") {
		t.Fatal("unescaped status")
	}
}

func TestRuleBrowserPreview(t *testing.T) {
	if os.Getenv("ARXWALL_RULE_PREVIEW") != "1" {
		t.Skip("opt-in synthetic browser fixture")
	}
	h, _, _ := fixture(t)
	v := consoleRuleVectors(t)
	var selected atomic.Int32
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		if resource != "pf-rules" {
			return backend.Document{}, backend.Failure{Code: "not_implemented"}
		}
		if q.Get("generation") != "" && selected.Add(1) > 1 {
			return backend.Document{}, backend.Failure{Code: "generation_expired"}
		}
		name := "precision-page"
		if q.Get("cursor") != "" {
			name = "stale"
		}
		var d backend.Document
		_ = json.Unmarshal(v[name], &d)
		if q.Get("cursor") != "" {
			var rows []backend.RuleCounter
			_ = json.Unmarshal(d.Page.Items, &rows)
			n := uint32(4)
			rows[0].Number = &n
			d.Page.Offset, d.Page.Next = 1, nil
			d.Page.Items, _ = json.Marshal(rows)
		}
		return d, nil
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if h.asset(w, r) {
			return
		}
		h.page(w, r, session{csrf: "synthetic-no-authority"}, "Synthetic public rule fixture · layout only")
	}))
	defer server.Close()
	fmt.Println("Synthetic rule preview:", server.URL)
	<-t.Context().Done()
}
