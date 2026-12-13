// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gonz0w/arxwall-console/internal/backend"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

func TestTrafficPreviewSession(t *testing.T) {
	p := authenticatedTraffic(t)
	const page = "/traffic?interface=em0"
	get := func(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		return serve(p.handler, fragment(request(p.handler, "GET", path, "", cookies...)))
	}
	unauthorized := func(cookies ...*http.Cookie) {
		t.Helper()
		before := p.reads.Load()
		w := get(page, cookies...)
		if w.Code != 401 || w.Header().Get("HX-Redirect") != "/login" || w.Body.Len() != 0 || p.reads.Load() != before {
			t.Fatal("unauthorized fragment must return to login without reading history")
		}
	}
	unauthorized()
	s, nonce := signIn(t, p.handler, p.token)
	for _, extra := range []string{"&interface=em0", "&unknown=value", "&interval=invalid"} {
		if w := get(page+extra, s); w.Code != 400 || p.reads.Load() != 0 {
			t.Errorf("invalid selector %q returned %d with %d reads", extra, w.Code, p.reads.Load())
		}
	}
	for _, key := range []string{"Origin", "Host"} {
		r := fragment(request(p.handler, "GET", page, "", s))
		if key == "Host" {
			r.Host = "other.invalid"
		} else {
			r.Header.Set(key, "http://other.invalid")
		}
		if w := serve(p.handler, r); w.Code != 403 || p.reads.Load() != 0 {
			t.Errorf("foreign %s returned %d with %d reads", key, w.Code, p.reads.Load())
		}
	}
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 10; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			w := get(page, s)
			body := w.Body.String()
			if w.Code != 200 || w.Header().Get("X-Arxwall-Fragment") != "workspace" ||
				strings.Count(body, "<tr>") != 361 || !strings.Contains(body, `id="traffic-chart-data"`) ||
				strings.Contains(body, p.token) || strings.Contains(body, p.management) {
				t.Errorf("incomplete or unsafe maximum history (%d)", w.Code)
			}
		}()
	}
	close(start)
	group.Wait()
	if p.reads.Load() != 10 {
		t.Fatal("expected one history read per page")
	}
	pinned := "interface=flap0&generation=" + syntheticTraffic(t, 360, false).Observation.Generation
	for _, tc := range []struct {
		query  string
		status int
		rows   int
	}{
		{"interface=gap0", 200, 25},
		{"interface=flap0", 200, 360},
		{pinned, 503, 0},
		{pinned, 200, 360},
		{"interface=" + url.QueryEscape(hostileName), 200, 25},
		{"interface=em0&generation=" + strings.Repeat("b", 32) + ".1", 410, 0},
		{"interface=em0&interval=" + strings.Repeat("b", 32) + ".1", 404, 0},
	} {
		before := p.reads.Load()
		w := get("/traffic?"+tc.query, s)
		code, body := w.Code, w.Body.String()
		if code != tc.status || p.reads.Load() != before+1 || strings.Contains(body, hostileName) ||
			(tc.rows == 0 && (strings.Contains(body, "<svg") || strings.Contains(body, "traffic-chart-data"))) ||
			(tc.rows > 0 && strings.Count(body, "<tr>") != tc.rows+1) {
			t.Errorf("unexpected history response for %q (%d)", tc.query, code)
		}
	}
	logout := func(csrf string) int {
		r := request(p.handler, "POST", "/logout", url.Values{"csrf": {csrf}}.Encode(), s)
		return serve(p.handler, r).Code
	}
	if logout("invalid") != 403 || get(page, s).Code != 200 || logout(nonce) != 303 {
		t.Fatal("only valid sign-out should revoke the session")
	}
	unauthorized(s)
}

const hostileName = `</template><script>bad()</script>&"雪`

type trafficFixture struct {
	handler                      *handler
	token, management, tokenFile string
	reads                        atomic.Int32
}

// Only the Core replies are synthetic. Use the normal Console handler,
// credentials, HTTP client and history validation for full and HTMX views.
func authenticatedTraffic(t *testing.T) *trafficFixture {
	t.Helper()
	dir := t.TempDir()
	h, token, _ := fixtureIn(t, dir)
	management, err := privatefile.Random()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "management.token"), []byte(management+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := &trafficFixture{handler: h, token: token, management: management, tokenFile: filepath.Join(dir, "console.token")}
	history := map[string]backend.Document{
		"em0":       syntheticTraffic(t, 360, false),
		"flap0":     syntheticTraffic(t, 360, false),
		"gap0":      syntheticTraffic(t, 25, true),
		hostileName: syntheticTraffic(t, 25, true),
	}
	for name, d := range history {
		d.History.Interface = name
	}
	var reloads atomic.Int32
	fallback := h.backend
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+management || r.Header.Get("Cookie") != "" {
			deny(w, 403)
			return
		}
		const base = "/api/v1/observations/current"
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case base, base + "/counters":
			resource := "current"
			if r.URL.Path != base {
				resource = "counters"
			}
			doc, err := fallback.Read(r.Context(), resource, r.URL.Query())
			if err != nil {
				deny(w, 400)
				return
			}
			json.NewEncoder(w).Encode(doc)
		case base + "/history":
			p.reads.Add(1)
			q, err := backend.HistoryQuery(r.URL.RawQuery)
			if err != nil {
				deny(w, 400)
				return
			}
			doc, ok := history[q.Get("interface")]
			if !ok || (q.Has("generation") && q.Get("generation") != doc.Observation.Generation) {
				w.WriteHeader(http.StatusGone)
				fmt.Fprint(w, `{"version":1,"error":{"code":"generation_expired","message":"expired"}}`)
				return
			}
			// Pinned reloads alternate unavailability and a full recovery.
			if q.Get("interface") == "flap0" && q.Has("generation") && reloads.Add(1)%2 == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, `{"version":1,"error":{"code":"observation_pending","message":"pending"}}`)
				return
			}
			json.NewEncoder(w).Encode(doc)
		default:
			deny(w, 404)
		}
	}))
	t.Cleanup(core.Close)
	h.backend, err = backend.New(dir, core.Listener.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	h.trafficPreview = &plotAssets
	return p
}

func TestAuthenticatedTrafficBrowser(t *testing.T) {
	if os.Getenv("ARXWALL_TRAFFIC_SESSION") != "1" {
		t.Skip("manual authenticated browser check")
	}
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt)
	defer stop()
	p := authenticatedTraffic(t)
	server := httptest.NewUnstartedServer(p.handler)
	p.handler.authority = server.Listener.Addr().String()
	server.Start()
	defer server.Close()
	fmt.Println("Synthetic traffic session:", server.URL+"/login")
	fmt.Println("Temporary Console token file:", p.tokenFile)
	<-ctx.Done()
}
