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
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

func TestPFBackendToHTML(t *testing.T) {
	data, err := os.ReadFile("../../testdata/pf-v1-examples.json")
	var packet struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if err != nil || json.Unmarshal(data, &packet) != nil || len(packet.Fixtures) != 4 {
		t.Fatal("PF vectors")
	}
	for _, v := range packet.Fixtures {
		t.Run(v.Name, func(t *testing.T) {
			h, token, _ := fixture(t)
			s, _ := signIn(t, h, token)
			var doc backend.Document
			_ = json.Unmarshal(v.Response, &doc)
			// Retain the existing public OS/list summary, then add this PF vector.
			summary, _ := h.backend.Read(t.Context(), "current", nil)
			summary.PF, summary.Observation = doc.PF, doc.Observation
			summaryData, _ := json.Marshal(summary)
			var calls atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != "GET" || r.Header.Get("Origin") != "" {
					t.Error("browser headers crossed backend boundary")
				}
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Query().Get("generation") == strings.Repeat("b", 32)+".1" {
					w.WriteHeader(410)
					fmt.Fprint(w, `{"version":1,"error":{"code":"generation_expired"}}`)
					return
				}
				if r.URL.Path == "/api/v1/observations/current" {
					_, _ = w.Write(summaryData)
					return
				}
				if r.URL.Path != "/api/v1/observations/current/pf" {
					t.Error("unexpected backend operation")
				}
				_, _ = w.Write(v.Response)
			}))
			defer api.Close()
			directory := t.TempDir()
			_ = os.Chmod(directory, 0700)
			management, _ := privatefile.Random()
			if os.WriteFile(filepath.Join(directory, "management.token"), []byte(management+"\n"), 0600) != nil {
				t.Fatal("private fixture")
			}
			client, err := backend.New(directory, strings.TrimPrefix(api.URL, "http://"), "")
			if err != nil {
				t.Fatal(err)
			}
			h.backend = client
			for _, path := range []string{"/", "/system", "/access?generation=" + doc.Observation.Generation} {
				w := serve(h, request(h, "GET", path, "", s))
				body := w.Body.String()
				if w.Code != 200 || strings.Contains(body, management) || strings.Contains(body, token) || strings.Contains(body, s.Value) {
					t.Fatal("PF view unavailable/unsafe")
				}
				if path == "/system" {
					if !strings.Contains(body, "PF aggregate") {
						t.Fatal("PF health row missing")
					}
					continue
				}
				for _, label := range []string{"PF observation", "Latest attempt completed", "Facts completed", "do not show which connections your rules allow"} {
					if !strings.Contains(body, label) {
						t.Fatal("missing observation context", label)
					}
				}
				if doc.PF.Facts == nil {
					if !strings.Contains(body, "PF state and connection count are unavailable") || strings.Contains(body, "<dd>Disabled</dd>") {
						t.Fatal("missing became disabled/zero")
					}
				} else if !strings.Contains(body, "<dd>Disabled</dd>") || !strings.Contains(body, ">"+doc.PF.Facts.StateCount+"</dd>") {
					t.Fatal("false/decimal facts lost")
				}
				if doc.PF.State == "stale" && (!strings.Contains(body, "retained PF readings") || !strings.Contains(body, "native-error") || !strings.Contains(body, "2026-10-08 00:00:01 UTC") || !strings.Contains(body, "2026-10-08 00:00:00 UTC")) {
					t.Fatal("stale interval hidden")
				}
				if path == "/" && !strings.Contains(body, "/access?generation="+doc.Observation.Generation) {
					t.Fatal("PF detail link mixes generations")
				}
				if strings.HasPrefix(path, "/access") && !strings.Contains(body, "selected a retained observation") {
					t.Fatal("selection hidden")
				}
				if directory := os.Getenv("ARXWALL_PF_PREVIEW_DIR"); directory != "" {
					// Export only public fixture layouts; remove all forms and authority.
					clean := regexp.MustCompile(`(?s)<form\b.*?</form>`).ReplaceAllString(body, "")
					if strings.Contains(clean, csrf(t, body)) || strings.Contains(clean, "name=\"csrf\"") {
						t.Fatal("private form value in layout")
					}
					clean = strings.Replace(clean, "<body>", "<body><p class=\"notice\">Public synthetic PF fixture · layout preview only</p>", 1)
					name := "overview"
					if strings.HasPrefix(path, "/access") {
						name = "access"
					}
					if os.WriteFile(filepath.Join(directory, v.Name+"-"+name+".html"), []byte(clean), 0600) != nil {
						t.Fatal("layout export")
					}
				}
			}
			before := calls.Load()
			if serve(h, request(h, "GET", "/access?limit=1", "", s)).Code != 400 || calls.Load() != before {
				t.Fatal("PF pagination reached backend")
			}
			w := serve(h, request(h, "GET", "/access?generation="+strings.Repeat("b", 32)+".1", "", s))
			if w.Code != 410 || !strings.Contains(w.Body.String(), "observation has expired") || calls.Load() != before+1 {
				t.Fatal("expired selection fallback")
			}
		})
	}
}

func TestPFUnknownStatusEscapingAndUnconfigured(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	w := serve(h, request(h, "GET", "/access", "", s))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "PF observations are not configured") {
		t.Fatal("unconfigured observation claim")
	}
	summary, _ := h.backend.Read(t.Context(), "current", nil)
	enabled := true
	count := 1
	at := summary.Observation.Completed
	summary.PF = &backend.PFSection{Section: backend.Section{State: "<script>unknown</script>", Latest: "future-result", Count: &count, FactsStarted: &at, FactsCompleted: &at}, Facts: &backend.PFFacts{Enabled: &enabled, StateCount: "0"}}
	h.backend = readerFunc(func(_ context.Context, _ string, _ url.Values) (backend.Document, error) { return summary, nil })
	w = serve(h, request(h, "GET", "/access", "", s))
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "unfamiliar collection status") || strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "<dd>Enabled</dd>") {
		t.Fatal("unknown state promoted or unescaped")
	}
}
