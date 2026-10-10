// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

var testToken = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))

func testCredential() Credential { return Credential{sha256.Sum256([]byte(testToken)), true} }

type fixtureProvider struct {
	mu               sync.Mutex
	view             observation.View
	err              error
	reads, refreshes int
	result           observation.RefreshResult
	pfConfigured     bool
	rulesConfigured  bool
	history          observation.TrafficHistory
	historyReads     int
}

func (f *fixtureProvider) Traffic(id observation.ID, name string) (observation.TrafficHistory, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.historyReads++
	if id != (observation.ID{}) && id != f.view.ID {
		return observation.TrafficHistory{}, observation.ErrExpired
	}
	if f.err != nil {
		return observation.TrafficHistory{}, f.err
	}
	if name != f.history.Interface {
		return observation.TrafficHistory{}, observation.ErrInterfaceNotObserved
	}
	return f.history, nil
}

func (f *fixtureProvider) PFRulesConfigured() bool { return f.rulesConfigured }

func (f *fixtureProvider) PFConfigured() bool { return f.pfConfigured }

func (f *fixtureProvider) Read(id observation.ID) (observation.View, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if id != (observation.ID{}) && id != f.view.ID {
		return observation.View{}, observation.ErrExpired
	}
	return f.view, f.err
}
func (f *fixtureProvider) Refresh() observation.RefreshResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshes++
	return f.result
}
func sectionFixture[T any](facts T) observation.Section[T] {
	at := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	return observation.Section[T]{State: observation.Ready, LatestStatus: inventory.Ready, AttemptStarted: at, AttemptCompleted: at, FactsStarted: at, FactsCompleted: at, Facts: &facts}
}
func fixtureView() observation.View {
	id := observation.ID{Sequence: 1}
	id.Context[0] = 1
	at := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	return observation.View{ID: id, Started: at, Completed: at, AsOf: at,
		OS:         sectionFixture(inventory.OS{Name: "OpenBSD", Release: "7.9", Architecture: "amd64"}),
		Interfaces: sectionFixture([]inventory.Interface{{Name: "em0", Index: 1, Addresses: []inventory.Address{{IP: "192.0.2.1", PrefixLength: 24}}}, {Name: "em1", Index: 2}, {Name: "<script>", Index: 3}}),
		Counters:   sectionFixture([]inventory.Counter{{Name: "em0", ReceivedBytes: 1<<63 + 1, SentBytes: ^uint64(0)}}),
		IPv4Routes: sectionFixture([]inventory.Route{{Destination: "0.0.0.0/0", References: ^uint64(0)}}),
		IPv6Routes: sectionFixture([]inventory.Route{})}
}
func testHandler() (*handler, *fixtureProvider) {
	f := &fixtureProvider{view: fixtureView(), result: observation.Coalesced}
	return &handler{authority: "127.0.0.1:12345", credential: testCredential(), source: f, slots: make(chan struct{}, 32),
		failures: bucket{tokens: 20, capacity: 20, rate: 2, updated: time.Now()}, refreshes: bucket{tokens: 6, capacity: 6, rate: 0.6, updated: time.Now()}}, f
}
func request(h *handler, method, path string, edit func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Host = h.authority
	r.Header.Set("Authorization", "Bearer "+testToken)
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func object(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &value); err != nil {
		t.Fatal(err, w.Body.String())
	}
	return value
}
func TestSecurityDenialDoesNotReadCache(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*http.Request)
		status int
	}{
		{"missing credential", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"wrong credential", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 43)) }, 401},
		{"duplicate credential", func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testToken) }, 401},
		{"cookie only", func(r *http.Request) { r.Header.Del("Authorization"); r.Header.Set("Cookie", "token="+testToken) }, 401},
		{"hostile host", func(r *http.Request) { r.Host = "evil.example" }, 403},
		{"loopback other port", func(r *http.Request) { r.Host = "127.0.0.1:9" }, 403},
		{"origin", func(r *http.Request) { r.Header.Set("Origin", "http://"+r.Host) }, 403},
		{"empty origin", func(r *http.Request) { r.Header.Set("Origin", "") }, 403},
		{"fetch", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, 403},
		{"absolute proxy target", func(r *http.Request) { r.URL.Scheme = "http"; r.URL.Host = r.Host }, 403},
		{"body", func(r *http.Request) { r.ContentLength = 1 }, 400},
		{"chunked", func(r *http.Request) { r.ContentLength = -1; r.TransferEncoding = []string{"chunked"} }, 400},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			h, f := testHandler()
			w := request(h, "GET", "/api/v1/status", test.edit)
			if w.Code != test.status || f.reads != 0 || f.refreshes != 0 || strings.Contains(w.Body.String(), testToken) || w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatal(w.Code, w.Body.String(), f.reads)
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("unsafe response headers")
			}
		})
	}
}
func TestAuthenticationThrottleDoesNotLockOutValidClient(t *testing.T) {
	h, f := testHandler()
	for n := 0; n < 21; n++ {
		w := request(h, "GET", "/api/v1/status", func(r *http.Request) { r.Header.Del("Authorization") })
		want := 401
		if n == 20 {
			want = 429
		}
		if w.Code != want {
			t.Fatal(n, w.Code)
		}
	}
	if w := request(h, "GET", "/api/v1/status", nil); w.Code != 200 || f.reads != 1 {
		t.Fatal("valid client locked out", w.Code)
	}
}
func TestPaginationPreservesGenerationAndExactIntegers(t *testing.T) {
	h, f := testHandler()
	w := request(h, "GET", "/api/v1/observations/current/interfaces?limit=2", nil)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	value := object(t, w)
	page := value["page"].(map[string]any)
	cursor := page["next_cursor"].(string)
	if len(page["items"].([]any)) != 2 || value["observation"].(map[string]any)["generation"] != generation(f.view.ID) {
		t.Fatal(value)
	}
	w = request(h, "GET", "/api/v1/observations/current/interfaces?cursor="+url.QueryEscape(cursor), nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>") {
		t.Fatal(w.Code, w.Body.String())
	}
	page = object(t, w)["page"].(map[string]any)
	if page["offset"] != float64(2) || page["next_cursor"] != nil || len(page["items"].([]any)) != 1 {
		t.Fatal(page)
	}
	w = request(h, "GET", "/api/v1/observations/current/counters", nil)
	row := object(t, w)["page"].(map[string]any)["items"].([]any)[0].(map[string]any)
	if row["received_bytes"] != "9223372036854775809" || row["sent_bytes"] != "18446744073709551615" {
		t.Fatal("integer precision lost", row)
	}
	w = request(h, "GET", "/api/v1/observations/current/routes", nil)
	value = object(t, w)
	row = value["page"].(map[string]any)["items"].([]any)[0].(map[string]any)
	if value["complete"] != true || row["references"] != "18446744073709551615" || row["mtu"] != nil || row["mtu_locked"] != nil {
		t.Fatal(value)
	}
	f.view.ID.Sequence++ // Simulate eviction: old cursor must not switch to current.
	w = request(h, "GET", "/api/v1/observations/current/interfaces?cursor="+url.QueryEscape(cursor), nil)
	if w.Code != 410 {
		t.Fatal("cursor mixed generation", w.Code)
	}
}
func TestAbsentEmptyAndStaleSections(t *testing.T) {
	h, f := testHandler()
	f.view.Counters = observation.Section[[]inventory.Counter]{State: observation.Missing, LatestStatus: inventory.PermissionDenied}
	w := request(h, "GET", "/api/v1/observations/current/counters", nil)
	value := object(t, w)
	page := value["page"].(map[string]any)
	s := value["section"].(map[string]any)
	if w.Code != 200 || page["total"] != nil || page["items"] != nil || s["facts_completed"] != nil || s["latest_status"] != "permission-denied" {
		t.Fatal(value)
	}
	f.view.Counters = sectionFixture([]inventory.Counter{})
	value = object(t, request(h, "GET", "/api/v1/observations/current/counters", nil))
	page = value["page"].(map[string]any)
	if page["total"] != float64(0) || len(page["items"].([]any)) != 0 {
		t.Fatal("empty lost", page)
	}
	f.view.Counters = sectionFixture([]inventory.Counter{{Name: "em0", SentBytes: 7}})
	f.view.Counters.State = observation.Stale
	f.view.Counters.LatestStatus = inventory.Timeout
	value = object(t, request(h, "GET", "/api/v1/observations/current", nil))
	s = value["counters"].(map[string]any)
	if s["state"] != "stale" || s["latest_status"] != "timeout" || s["facts_completed"] == nil {
		t.Fatal("stale hidden", s)
	}
	f.err = observation.ErrPending
	if w := request(h, "GET", "/api/v1/observations/current", nil); w.Code != 503 {
		t.Fatal(w.Code)
	}
	value = object(t, request(h, "GET", "/api/v1/status", nil))
	if value["pending"] != true || value["observation"] != nil {
		t.Fatal(value)
	}
	f.err = nil
	f.view.IPv6Routes.Facts = nil
	value = object(t, request(h, "GET", "/api/v1/observations/current/routes", nil))
	if value["complete"] != false || value["ipv6"].(map[string]any)["count"] != nil {
		t.Fatal("partial route table looks complete", value)
	}
}
func TestRequestsRejectAmbiguityAndRefreshIsBounded(t *testing.T) {
	h, f := testHandler()
	for _, path := range []string{
		"/api/v1/observations/current/interfaces?limit=0", "/api/v1/observations/current/interfaces?limit=501",
		"/api/v1/observations/current/interfaces?limit=01", "/api/v1/observations/current/interfaces?limit=1&limit=2",
		"/api/v1/observations/current/interfaces?generation=bad", "/api/v1/observations/current/interfaces?cursor=bad",
		"/api/v1/observations/current?limit=2", "/api/v1/status?token=secret", "/api/v1/%73tatus",
		"/api/v1/observations/current/routes?unknown=1", "/api/v1/observations/current/routes?bad=%zz",
	} {
		if w := request(h, "GET", path, nil); w.Code != 400 {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	if f.reads != 0 {
		t.Fatal("invalid queries read cache")
	}
	if w := request(h, "POST", "/api/v1/status", nil); w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Fatal(w.Code)
	}
	if w := request(h, "GET", "/api/v1/observations/current/pf", nil); w.Code != 501 {
		t.Fatal("PF fabricated", w.Code)
	}
	if w := request(h, "POST", "/api/v1/refresh", nil); w.Code != 400 || f.refreshes != 0 {
		t.Fatal("unmarked refresh accepted")
	}
	for n := 0; n < 7; n++ {
		w := request(h, "POST", "/api/v1/refresh", func(r *http.Request) { r.Header.Set("X-Arxwall-Request", "1") })
		want := 202
		if n == 6 {
			want = 429
		}
		if w.Code != want {
			t.Fatal(n, w.Code, w.Body.String())
		}
	}
	if f.refreshes != 6 {
		t.Fatal("refresh unbounded")
	}
}
func TestCursorCannotChangeResourceOrLimit(t *testing.T) {
	h, _ := testHandler()
	w := request(h, "GET", "/api/v1/observations/current/interfaces?limit=1", nil)
	cursor := object(t, w)["page"].(map[string]any)["next_cursor"].(string)
	for _, query := range []string{"cursor=" + cursor + "&limit=2", "cursor=" + cursor + "&generation=bad"} {
		if w := request(h, "GET", "/api/v1/observations/current/interfaces?"+query, nil); w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
	if w := request(h, "GET", "/api/v1/observations/current/routes?cursor="+cursor, nil); w.Code != 400 {
		t.Fatal("cross-resource cursor accepted", w.Code)
	}
}
func TestConcurrentBoundary(t *testing.T) {
	h, f := testHandler()
	var wg sync.WaitGroup
	for n := 0; n < 20; n++ {
		wg.Go(func() {
			for k := 0; k < 10; k++ {
				if w := request(h, "GET", "/api/v1/status", nil); w.Code != 200 {
					t.Error(w.Code)
				}
			}
		})
	}
	wg.Wait()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reads != 200 {
		t.Fatal(f.reads)
	}
}

func TestRealLoopbackServerAndShutdown(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", "[::]:0", "192.0.2.1:0", "localhost:0", "[::ffff:127.0.0.1]:0"} {
		if l, err := Listen(address); err == nil {
			l.Close()
			t.Fatal("unsafe bind", address)
		}
	}
	l, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixtureProvider{view: fixtureView()}
	s, err := newServer(l, f, testCredential())
	if err != nil {
		l.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	r, _ := http.NewRequest("GET", "http://"+l.Addr().String()+"/api/v1/status", nil)
	r.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(conn, "GET /api/v1/status HTTP/1.1\r\nHost: "+l.Addr().String()+"\r\nX-Flood: "+strings.Repeat("a", 20000)+"\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	large, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	large.Body.Close()
	conn.Close()
	if large.StatusCode != 431 {
		t.Fatal("header limit", large.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("shutdown leaked")
	}
	if conn, err := net.DialTimeout("tcp", l.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("listener survived shutdown")
	}
}

func TestRootServerRefusal(t *testing.T) {
	if os.Getuid() != 0 && os.Geteuid() != 0 {
		t.Skip("required separately in the disposable root probe")
	}
	if _, err := NewServer(nil, nil, Credential{}); !errors.Is(err, ErrIdentity) {
		t.Fatal("root management not refused", err)
	}
}

func TestPublicServerBothLoopbackFamilies(t *testing.T) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("public constructor deliberately refuses root")
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			listener, err := Listen(address)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			cache, err := observation.New()
			if err != nil {
				t.Fatal(err)
			}
			server, err := NewServer(listener, cache, testCredential())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- server.Serve(ctx) }()
			client := &http.Client{Timeout: 3 * time.Second}
			defer client.CloseIdleConnections()
			r, _ := http.NewRequest("GET", "http://"+listener.Addr().String()+"/api/v1/status", nil)
			r.Header.Set("Authorization", "Bearer "+testToken)
			response, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			var status map[string]any
			err = json.NewDecoder(response.Body).Decode(&status)
			response.Body.Close()
			if err != nil || response.StatusCode != 200 || status["pending"] != true || status["observation"] != nil {
				t.Fatal("public pending cache response", response.StatusCode, status, err)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(7 * time.Second):
				t.Fatal("public server shutdown leaked")
			}
		})
	}
}
func TestCredentialFilesAndRevocation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	credential, err := CreateCredential(dir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, credentialFile))
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSuffix(string(data), "\n")
	loaded, err := LoadCredential(dir)
	if err != nil || !loaded.accepts(token) || !credential.accepts(token) {
		t.Fatal("credential mismatch", err)
	}
	if _, err := CreateCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("overwrite accepted")
	}
	if err := os.Chmod(filepath.Join(dir, credentialFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("public token accepted")
	}
	os.Remove(filepath.Join(dir, credentialFile))
	if err := os.Symlink("missing", filepath.Join(dir, credentialFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("symlink creation accepted")
	}
	if _, err := LoadCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("symlink loading accepted")
	}
	os.Remove(filepath.Join(dir, credentialFile))
	rotated, err := CreateCredential(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.accepts(token) {
		t.Fatal("revoked credential accepted by new verifier")
	}
	if err := os.Link(filepath.Join(dir, credentialFile), filepath.Join(dir, "copy")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("hard-linked token accepted")
	}
	os.Remove(filepath.Join(dir, "copy"))
	if err := os.WriteFile(filepath.Join(dir, credentialFile), []byte(strings.Repeat("?", 43)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("malformed token accepted")
	}
	os.Remove(filepath.Join(dir, credentialFile))
	if err := syscall.Mkfifo(filepath.Join(dir, credentialFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("FIFO token accepted")
	}
	os.Chmod(dir, 0o755)
	if _, err := LoadCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("public directory accepted")
	}
}

func TestHandlerAndConnectionCaps(t *testing.T) {
	h, f := testHandler()
	for n := 0; n < cap(h.slots); n++ {
		h.slots <- struct{}{}
	}
	if w := request(h, "GET", "/api/v1/status", nil); w.Code != 429 || f.reads != 0 {
		t.Fatal("handler overload queued or read")
	}
	for n := 0; n < cap(h.slots); n++ {
		<-h.slots
	}
	left, right := net.Pipe()
	defer right.Close()
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	c := &limitedConn{Conn: left, slots: slots}
	var wg sync.WaitGroup
	for n := 0; n < 10; n++ {
		wg.Go(func() { c.Close() })
	}
	wg.Wait()
	if len(slots) != 0 {
		t.Fatal("connection slot leaked")
	}
	b := bucket{tokens: 0, capacity: 20, rate: 2, updated: time.Unix(100, 0)}
	if b.allow(time.Unix(99, 0)) || !b.allow(time.Unix(101, 0)) {
		t.Fatal("throttle clock/refill handling")
	}
}

func FuzzManagementSelectors(f *testing.F) {
	for _, s := range []string{"", "limit=100", "generation=01000000000000000000000000000000.1", "cursor=bad", "limit=1&limit=2"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		sel, err := selectPage(raw, "/routes", true)
		if err == nil && (sel.limit < 1 || sel.limit > 500 || sel.offset < 0 || sel.offset > 8192) {
			t.Fatal("selector bounds escaped")
		}
	})
}

var updateExamples = flag.Bool("update-contract-examples", false, "explicitly regenerate synthetic public contract examples")

func TestContractExamples(t *testing.T) {
	type vector struct {
		Name     string         `json:"name"`
		Method   string         `json:"method"`
		Target   string         `json:"target"`
		Status   int            `json:"status"`
		Response map[string]any `json:"response"`
	}
	type examples struct {
		Version  int      `json:"version"`
		Fixtures []vector `json:"fixtures"`
	}
	cases := []vector{
		{Name: "summary", Method: "GET", Target: "/api/v1/observations/current"},
		{Name: "interface-page", Method: "GET", Target: "/api/v1/observations/current/interfaces?limit=2"},
		{Name: "counter-precision", Method: "GET", Target: "/api/v1/observations/current/counters"},
		{Name: "routes", Method: "GET", Target: "/api/v1/observations/current/routes"},
		{Name: "pf-unimplemented", Method: "GET", Target: "/api/v1/observations/current/pf"},
	}
	actual := examples{Version: 1}
	for _, test := range cases {
		h, _ := testHandler()
		w := request(h, test.Method, test.Target, nil)
		test.Status, test.Response = w.Code, object(t, w)
		actual.Fixtures = append(actual.Fixtures, test)
	}
	path := "../../docs/contracts/management-v1-examples.json"
	if *updateExamples {
		data, err := json.MarshalIndent(actual, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var expected examples
	if err := json.Unmarshal(data, &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatal("public examples differ from actual JSON; review before explicit regeneration")
	}
}
