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
)

func consoleServiceVectors(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("../../testdata/services-v1-examples.json")
	var v struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if err != nil || json.Unmarshal(data, &v) != nil || len(v.Fixtures) != 4 {
		t.Fatal("service vectors")
	}
	out := map[string]json.RawMessage{}
	for _, r := range v.Fixtures {
		out[r.Name] = r.Response
	}
	return out
}

func TestServicesBackendHTMLAndFragment(t *testing.T) {
	for name, data := range consoleServiceVectors(t) {
		t.Run(name, func(t *testing.T) {
			h, token, _ := fixture(t)
			s, _ := signIn(t, h, token)
			var original backend.Document
			_ = json.Unmarshal(data, &original)
			generation := original.Observation.Generation
			var calls atomic.Int32
			credential := ruleBackend(t, h, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/api/v1/observations/current/services" || r.URL.Query().Get("generation") != generation || r.Header.Get("HX-Request") != "" {
					t.Error("public read scope")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(data)
			})
			path := "/system/services?generation=" + generation
			full := serve(h, request(h, "GET", path, "", s))
			part := serve(h, fragment(request(h, "GET", path, "", s)))
			body := full.Body.String()
			start, end := strings.Index(body, `<main id="workspace"`), strings.Index(body, `</main>`)+len(`</main>`)
			if full.Code != 200 || part.Code != 200 || start < 0 || end < start || part.Body.String() != body[start:end] || calls.Load() != 2 {
				t.Fatal("single-read full/fragment parity")
			}
			for _, phrase := range []string{"Health and enablement are unknown", "Optional absence is not an appliance alarm", "host-process-names", "all visible local users and routing tables", "Latest attempt completed", "Facts started", "Facts completed", `aria-label="Process observations" tabindex="0"`, `href="/system" aria-current="page"`, `href="/system?generation=` + generation + `"`, path, "Reload view", "Request collection"} {
				if !strings.Contains(body, phrase) {
					t.Fatal("missing context", phrase)
				}
			}
			for _, secret := range []string{token, credential, s.Value} {
				if strings.Contains(body, secret) {
					t.Fatal("secret exposed")
				}
			}
			if name == "missing_after_denial" {
				if !strings.Contains(body, "Process facts unavailable") || strings.Contains(body, ">dhcpd</th>") {
					t.Fatal("missing became zero")
				}
			} else {
				for _, n := range []string{"dhcpd", "dhcpleased", "iked", "nsd", "ntpd", "rad", "relayd", "slaacd", "sshd", "syslogd", "unbound", "unwind"} {
					if !strings.Contains(body, ">"+n+"</th>") {
						t.Fatal("allowlist row missing")
					}
				}
			}
			if name == "stale_after_timeout" && (!strings.Contains(body, "retained process readings") || !strings.Contains(body, "timeout")) {
				t.Fatal("stale hidden")
			}
			if name == "mixed_process_states" && (!strings.Contains(body, ">2</td>") || !strings.Contains(body, ">1</td>")) {
				t.Fatal("counts lost")
			}
		})
	}
}

func TestServicesFailuresQueriesAndAuth(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	var calls atomic.Int32
	h.backend = readerFunc(func(context.Context, string, url.Values) (backend.Document, error) {
		calls.Add(1)
		return backend.Document{}, backend.ErrConnection
	})
	for _, raw := range []string{"", "limit=1", "name=ntpd", "pid=1", "probe=health", "generation=x", "&", "%67eneration=0123456789abcdef0123456789abcdef.1", "generation=0123456789abcdef0123456789abcdef.1&"} {
		if serve(h, fragment(request(h, "GET", "/system/services?"+raw, "", s))).Code != 400 {
			t.Fatal("invalid selector accepted")
		}
	}
	if serve(h, fragment(request(h, "GET", "/system/services", ""))).Code != 401 || calls.Load() != 0 {
		t.Fatal("denial after backend access")
	}
	r := request(h, "GET", "/system/services", "", s)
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
		w := serve(h, fragment(request(h, "GET", "/system/services?generation=0123456789abcdef0123456789abcdef.1", "", s)))
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.phrase) || strings.Contains(w.Body.String(), "<table>") || !strings.Contains(w.Body.String(), `href="/system/services"`) {
			t.Fatal("failure retained facts or hid reason")
		}
	}
	if calls.Load() != 5 {
		t.Fatal("fallback read")
	}
}

func TestServicesUnknownStatusEscapesAndRetainsTimes(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	var v map[string]any
	_ = json.Unmarshal(consoleServiceVectors(t)["stale_after_timeout"], &v)
	v["section"].(map[string]any)["state"] = "<script>future</script>"
	v["section"].(map[string]any)["latest_status"] = "<b>future</b>"
	data, _ := json.Marshal(v)
	ruleBackend(t, h, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	w := serve(h, request(h, "GET", "/system/services", "", s))
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "<script>future") || !strings.Contains(body, "&lt;b&gt;future&lt;/b&gt;") || !strings.Contains(body, "unfamiliar collection status") {
		t.Fatal("unknown state treated as fresh or unescaped")
	}
	var d backend.Document
	_ = json.Unmarshal(data, &d)
	for _, at := range []string{d.Section.AttemptCompleted.UTC().Format("2006-01-02 15:04:05.999999999 UTC"), d.Section.FactsCompleted.UTC().Format("2006-01-02 15:04:05.999999999 UTC")} {
		if !strings.Contains(body, at) {
			t.Fatal("source interval lost")
		}
	}
}

func TestServiceBrowserPreview(t *testing.T) {
	if os.Getenv("ARXWALL_SERVICE_PREVIEW") != "1" {
		t.Skip("opt-in synthetic browser fixture")
	}
	h, _, _ := fixture(t)
	v := consoleServiceVectors(t)
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		if resource != "services" {
			return backend.Document{}, backend.Failure{Status: 404, Code: "not_found"}
		}
		name := "mixed_process_states"
		if q.Get("generation") == "0123456789abcdef0123456789abcdef.2" {
			name = "stale_after_timeout"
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
		h.page(w, r, session{csrf: "synthetic-no-authority"}, "Synthetic service fixture · layout only")
	}))
	defer srv.Close()
	fmt.Println("Synthetic service preview:", srv.URL)
	<-t.Context().Done()
}
