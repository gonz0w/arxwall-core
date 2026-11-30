// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gonz0w/arxwall-console/internal/backend"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func consoleCheckVectors(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/service-checks-v1-examples.json")
	var v struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
			Status   int
		}
	}
	if err != nil || json.Unmarshal(data, &v) != nil || len(v.Fixtures) != 18 {
		t.Fatal("service vectors")
	}
	out := map[string]json.RawMessage{}
	for _, r := range v.Fixtures {
		if r.Status == 200 {
			out[r.Name] = r.Response
		}
	}
	return out
}

func TestServiceChecksHTMLAndFragment(t *testing.T) {
	for name, data := range consoleCheckVectors(t) {
		t.Run(name, func(t *testing.T) {
			h, token, _ := fixture(t)
			s, _ := signIn(t, h, token)
			var d backend.Document
			_ = json.Unmarshal(data, &d)
			generation := d.Observation.Generation
			var calls atomic.Int32
			credential := ruleBackend(t, h, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/api/v1/observations/current/service-checks" || r.URL.Query().Get("generation") != generation || r.Header.Get("HX-Request") != "" {
					t.Error("public selection")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(data)
			})
			path := "/system/checks?generation=" + generation
			full := serve(h, request(h, "GET", path, "", s))
			part := serve(h, fragment(request(h, "GET", path, "", s)))
			body := full.Body.String()
			start, end := strings.Index(body, `<main id="workspace"`), strings.Index(body, `</main>`)+len(`</main>`)
			if full.Code != 200 || part.Code != 200 || start < 0 || end < start || part.Body.String() != body[start:end] || calls.Load() != 2 {
				t.Fatal("one-read full/fragment parity")
			}
			for _, phrase := range []string{"ntpd reports clock synchronized", backend.ServiceCheckLabel(d), "Local daemon report", "health and enablement remain unknown", "Optional absence is not an appliance alarm", "Freshness", "Latest collection result", d.Section.Latest, "Latest attempt completed", "Facts started", "Facts completed", `href="/system" aria-current="page"`, `href="/system/checks?generation=` + generation + `"`, `href="/system/checks?generation=` + generation + `"`, path, "Reload view", "Request collection"} {
				if !strings.Contains(body, phrase) {
					t.Fatal("missing context", phrase)
				}
			}
			for _, secret := range []string{token, credential, s.Value} {
				if strings.Contains(body, secret) {
					t.Fatal("secret exposed")
				}
			}
			for _, at := range []*time.Time{&d.Section.AttemptStarted, &d.Section.AttemptCompleted, d.Section.FactsStarted, d.Section.FactsCompleted} {
				if at != nil && !strings.Contains(body, at.UTC().Format("2006-01-02 15:04:05.999999999 UTC")) {
					t.Fatal("original interval hidden")
				}
			}
			if d.Section.State == "stale" && !strings.Contains(body, "retained report") {
				t.Fatal("stale hidden")
			}
		})
	}
}

func TestServiceChecksFailuresQueriesAndAuth(t *testing.T) {
	h, token, _ := fixture(t)
	s, csrfToken := signIn(t, h, token)
	var calls atomic.Int32
	h.backend = readerFunc(func(context.Context, string, url.Values) (backend.Document, error) {
		calls.Add(1)
		return backend.Document{}, backend.ErrConnection
	})
	for _, raw := range []string{"", "limit=1", "name=ntpd", "pid=1", "probe=health", "generation=x", "&", "%67eneration=0123456789abcdef0123456789abcdef.1", "generation=0123456789abcdef0123456789abcdef.1&"} {
		if serve(h, fragment(request(h, "GET", "/system/checks?"+raw, "", s))).Code != 400 {
			t.Fatal("invalid selector accepted")
		}
	}
	if serve(h, fragment(request(h, "GET", "/system/checks", ""))).Code != 401 || calls.Load() != 0 {
		t.Fatal("denial after backend access")
	}
	r := request(h, "GET", "/system/checks", "", s)
	r.Host = "foreign.invalid"
	if serve(h, r).Code != 403 || calls.Load() != 0 {
		t.Fatal("authority bypass")
	}
	for _, tc := range []struct {
		err    error
		status int
		phrase string
	}{
		{backend.Failure{Status: 404, Code: "not_found"}, 200, "unavailable on this Core version"},
		{backend.Failure{Status: 410, Code: "generation_expired"}, 410, "has expired"},
		{backend.Failure{Status: 503, Code: "observation_pending"}, 503, "first completed observation"},
		{backend.Failure{Status: 401, Code: "unauthorized"}, 503, "authenticate to Core"},
		{backend.ErrConnection, 502, "could not provide"},
	} {
		h.backend = readerFunc(func(context.Context, string, url.Values) (backend.Document, error) {
			calls.Add(1)
			return backend.Document{}, tc.err
		})
		full := serve(h, request(h, "GET", "/system/checks?generation=0123456789abcdef0123456789abcdef.1", "", s))
		w := serve(h, fragment(request(h, "GET", "/system/checks?generation=0123456789abcdef0123456789abcdef.1", "", s)))
		body := full.Body.String()
		start, end := strings.Index(body, `<main id="workspace"`), strings.Index(body, `</main>`)+len(`</main>`)
		if full.Code != w.Code || start < 0 || end < start || w.Body.String() != body[start:end] {
			t.Fatal("failure full/fragment mismatch")
		}
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.phrase) || strings.Contains(w.Body.String(), "ntpd reports clock synchronized") || !strings.Contains(w.Body.String(), `href="/system/checks"`) {
			t.Fatal("failure retained facts or hid reason")
		}
	}
	if calls.Load() != 10 {
		t.Fatal("fallback read")
	}
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		calls.Add(1)
		if resource != "refresh" || len(q) != 0 {
			t.Error("per-check collection authority")
		}
		return backend.Document{Version: 1, Result: "scheduled"}, nil
	})
	form := url.Values{"csrf": {csrfToken}, "return": {"/system/checks"}}
	refreshed := serve(h, request(h, "POST", "/refresh", form.Encode(), s))
	if refreshed.Code != 303 || refreshed.Header().Get("Location") != "/system/checks" || calls.Load() != 11 {
		t.Fatal("global refresh return flow changed")
	}
}

func TestServiceChecksUnknownValues(t *testing.T) {
	for _, field := range []string{"state", "latest_status", "result"} {
		t.Run(field, func(t *testing.T) {
			h, token, _ := fixture(t)
			session, _ := signIn(t, h, token)
			var v map[string]any
			_ = json.Unmarshal(consoleCheckVectors(t)["timeout_retains_satisfied"], &v)
			if field == "result" {
				v["checks"].([]any)[0].(map[string]any)[field] = "<script>future</script>"
			} else {
				v["section"].(map[string]any)[field] = "<script>future</script>"
			}
			data, _ := json.Marshal(v)
			ruleBackend(t, h, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(data)
			})
			w := serve(h, request(h, "GET", "/system/checks", "", session))
			body := w.Body.String()
			if w.Code != 200 || strings.Contains(body, "<script>future") || !strings.Contains(body, ">Unknown</p>") && !strings.Contains(body, ">Stale · Unknown</p>") || strings.Contains(body, ">Reported synchronized</p>") {
				t.Fatal("future value treated as success or unescaped")
			}
			if field != "result" && !strings.Contains(body, "&lt;script&gt;future&lt;/script&gt;") {
				t.Fatal("unknown status hidden")
			}
			var d backend.Document
			_ = json.Unmarshal(data, &d)
			for _, at := range []*time.Time{&d.Section.AttemptCompleted, d.Section.FactsCompleted} {
				if !strings.Contains(body, at.UTC().Format("2006-01-02 15:04:05.999999999 UTC")) {
					t.Fatal("source interval hidden")
				}
			}
		})
	}
}

func TestServiceCheckBrowserPreview(t *testing.T) {
	if os.Getenv("ARXWALL_CHECK_PREVIEW") != "1" {
		t.Skip("opt-in synthetic browser fixture")
	}
	h, _, _ := fixture(t)
	v := consoleCheckVectors(t)
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		if resource != "service-checks" {
			return backend.Document{}, backend.Failure{Status: 404, Code: "not_found"}
		}
		name := "reported_synchronized"
		if q.Get("generation") == "0123456789abcdef0123456789abcdef.2" {
			name = "timeout_retains_satisfied"
		} else if q.Get("generation") != "" && q.Get("generation") != "0123456789abcdef0123456789abcdef.1" {
			return backend.Document{}, backend.Failure{Status: 410, Code: "generation_expired"}
		}
		var d backend.Document
		_ = json.Unmarshal(v[name], &d)
		return d, nil
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers(w)
		if h.asset(w, r) {
			return
		}
		h.page(w, r, session{csrf: "synthetic-no-authority"}, "Synthetic service-check fixture · layout only")
	}))
	defer srv.Close()
	fmt.Println("Synthetic check preview:", srv.URL)
	<-t.Context().Done()
}
