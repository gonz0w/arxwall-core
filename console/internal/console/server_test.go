// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

type readerFunc func(context.Context, string, url.Values) (backend.Document, error)

func (f readerFunc) Read(c context.Context, r string, q url.Values) (backend.Document, error) {
	return f(c, r, q)
}
func fixture(t *testing.T) (*handler, string, *atomic.Int32) {
	t.Helper()
	return fixtureIn(t, t.TempDir())
}

func fixtureIn(t *testing.T, directory string) (*handler, string, *atomic.Int32) {
	t.Helper()
	os.Chmod(directory, 0o700)
	if privatefile.Create(directory) != nil {
		t.Fatal("credential")
	}
	token, err := privatefile.Load(directory, "console.token")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../testdata/management-v1-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Fixtures []struct {
			Name     string
			Response json.RawMessage
		}
	}
	if json.Unmarshal(data, &vectors) != nil {
		t.Fatal("vectors")
	}
	responses := map[string]backend.Document{}
	for _, f := range vectors.Fixtures {
		var d backend.Document
		if json.Unmarshal(f.Response, &d) != nil {
			t.Fatal("fixture")
		}
		responses[f.Name] = d
	}
	calls := new(atomic.Int32)
	b := readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		calls.Add(1)
		if q.Get("generation") == strings.Repeat("b", 32)+".1" {
			return backend.Document{}, backend.Failure{Status: 410, Code: "generation_expired"}
		}
		switch resource {
		case "current":
			return responses["summary"], nil
		case "interfaces":
			return responses["interface-page"], nil
		case "counters":
			return responses["counter-precision"], nil
		case "routes":
			return responses["routes"], nil
		case "pf":
			return backend.Document{}, backend.Failure{Status: 501, Code: "not_implemented"}
		case "refresh":
			return backend.Document{Version: 1, Result: "scheduled"}, nil
		}
		return backend.Document{}, backend.ErrQuery
	})
	listener, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	h, err := newHandler(listener, b, directory)
	if err != nil {
		t.Fatal(err)
	}
	return h, token, calls
}
func request(h *handler, method, path, body string, cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = h.authority
	if method == "POST" {
		r.Header.Set("Origin", "http://"+h.authority)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}
func serve(h *handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func namedCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrf(t *testing.T, body string) string {
	t.Helper()
	match := csrfPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatal("CSRF form field absent")
	}
	return match[1]
}
func signIn(t *testing.T, h *handler, token string, old ...*http.Cookie) (*http.Cookie, string) {
	t.Helper()
	login := serve(h, request(h, "GET", "/login", ""))
	pre := namedCookie(login, loginCookie)
	if pre == nil {
		t.Fatal("prelogin cookie")
	}
	form := url.Values{"csrf": {csrf(t, login.Body.String())}, "token": {token}}
	cookies := append(old, pre)
	w := serve(h, request(h, "POST", "/login", form.Encode(), cookies...))
	if w.Code != 303 {
		t.Fatalf("login status %d", w.Code)
	}
	s := namedCookie(w, sessionCookie)
	if s == nil || !s.HttpOnly || s.SameSite != http.SameSiteStrictMode || s.Secure || s.Path != "/" {
		t.Fatal("development session cookie policy")
	}
	page := serve(h, request(h, "GET", "/", "", s))
	if page.Code != 200 {
		t.Fatal("overview")
	}
	return s, csrf(t, page.Body.String())
}

func TestSupersededLoginFormOffersFreshStart(t *testing.T) {
	h, token, calls := fixture(t)
	first := serve(h, request(h, "GET", "/login", ""))
	second := serve(h, request(h, "GET", "/login", ""))
	form := url.Values{"csrf": {csrf(t, first.Body.String())}, "token": {token}}
	w := serve(h, request(h, "POST", "/login", form.Encode(), namedCookie(second, loginCookie)))
	body := w.Body.String()
	if w.Code != http.StatusForbidden || !strings.Contains(body, `href="/login"`) ||
		strings.Contains(body, `name="csrf"`) || strings.Contains(body, token) ||
		len(w.Result().Cookies()) != 0 || calls.Load() != 0 {
		t.Fatal("superseded form must offer a new sign-in without granting a session or replaying credentials")
	}
	signIn(t, h, token)
}

func TestBrowserAuthenticationAndAllViews(t *testing.T) {
	h, token, calls := fixture(t)
	w := serve(h, request(h, "GET", "/", ""))
	if w.Code != 303 || calls.Load() != 0 {
		t.Fatal("unauthenticated observation")
	}
	s, csrfToken := signIn(t, h, token)
	for _, path := range []string{"/", "/networks", "/networks/routes", "/traffic", "/system", "/access", "/vpn"} {
		w := serve(h, request(h, "GET", path, "", s))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Read-only development") || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), s.Value) {
			t.Fatalf("unsafe/missing view %s: %d", path, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "same-origin" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal("security headers")
		}
	}
	w = serve(h, request(h, "GET", "/traffic", "", s))
	if !strings.Contains(w.Body.String(), "18446744073709551615") || !strings.Contains(w.Body.String(), "not throughput") {
		t.Fatal("counter precision/rate gap")
	}
	w = serve(h, request(h, "GET", "/networks", "", s))
	if !strings.Contains(w.Body.String(), "cursor=") || !strings.Contains(w.Body.String(), "Observation") {
		t.Fatal("generation paging")
	}
	form := url.Values{"csrf": {csrfToken}, "return": {"/networks"}}
	w = serve(h, request(h, "POST", "/refresh", form.Encode(), s))
	if w.Code != 303 || w.Header().Get("Location") != "/networks" {
		t.Fatal("refresh")
	}
	w = serve(h, request(h, "GET", "/networks", "", s))
	if !strings.Contains(w.Body.String(), "Collection requested") {
		t.Fatal("refresh feedback")
	}
	w = serve(h, request(h, "POST", "/logout", url.Values{"csrf": {csrfToken}}.Encode(), s))
	if w.Code != 303 {
		t.Fatal("logout")
	}
	if serve(h, request(h, "GET", "/", "", s)).Code != 303 {
		t.Fatal("revoked session usable")
	}
}

func TestHTTPAuthenticationCookieLifecycle(t *testing.T) {
	h, token, _ := fixture(t)
	s := httptest.NewUnstartedServer(h)
	h.authority = s.Listener.Addr().String()
	s.Start()
	defer s.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	get := func(path string) string {
		t.Helper()
		r, err := c.Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		if err != nil || r.StatusCode != 200 {
			t.Fatal("HTTP page unavailable")
		}
		return string(body)
	}
	post := func(path string, form url.Values) string {
		t.Helper()
		r, err := http.NewRequest("POST", s.URL+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", s.URL)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		response, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != 200 {
			t.Fatal("HTTP form unavailable")
		}
		return string(body)
	}
	login := get("/login")
	for _, path := range []string{"/favicon.ico", "/missing-resource"} {
		r, err := c.Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 404 || len(r.Cookies()) != 0 {
			t.Fatal("resource probe replaced sign-in challenge")
		}
	}
	page := post("/login", url.Values{"csrf": {csrf(t, login)}, "token": {token}})
	if !strings.Contains(page, "Observation") || strings.Contains(page, token) {
		t.Fatal("HTTP sign-in failed")
	}
	if !strings.Contains(get("/traffic"), "18446744073709551615") {
		t.Fatal("HTTP authenticated navigation failed")
	}
	loggedOut := post("/logout", url.Values{"csrf": {csrf(t, page)}})
	if !strings.Contains(loggedOut, "Sign in") || !strings.Contains(get("/"), "Sign in") {
		t.Fatal("HTTP logout failed")
	}
}

func TestHostOriginCSRFAndLoginThrottle(t *testing.T) {
	h, token, calls := fixture(t)
	s, csrfToken := signIn(t, h, token)
	before := calls.Load()
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"host", func(r *http.Request) { r.Host = "evil.example" }},
		{"origin", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }},
		{"missing-origin", func(r *http.Request) { r.Header.Del("Origin") }},
		{"opaque-origin", func(r *http.Request) { r.Header.Set("Origin", "null") }},
		{"duplicate-origin", func(r *http.Request) { r.Header.Add("Origin", "http://"+h.authority) }},
		{"cross-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{"same-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }},
		{"absolute", func(r *http.Request) { r.URL.Host = "evil.example"; r.URL.Scheme = "http" }},
		{"query", func(r *http.Request) { r.URL.RawQuery = "token=redacted-fixture" }},
		{"wrong-csrf", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("csrf=wrong&return=%2F")) }},
		{"duplicate-csrf", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(url.Values{"csrf": {csrfToken, csrfToken}, "return": {"/"}}.Encode()))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(h, "POST", "/refresh", url.Values{"csrf": {csrfToken}, "return": {"/"}}.Encode(), s)
			r.URL.Host = ""
			r.URL.Scheme = ""
			tc.change(r)
			w := serve(h, r)
			if w.Code != 403 || strings.Contains(w.Body.String(), "redacted-fixture") {
				t.Fatal("request boundary bypass")
			}
		})
	}
	if calls.Load() != before {
		t.Fatal("denial reached backend")
	}
	prePage := serve(h, request(h, "GET", "/login", ""))
	pre := namedCookie(prePage, loginCookie)
	form := url.Values{"csrf": {csrf(t, prePage.Body.String())}, "token": {"invalid"}}
	frozen := time.Now()
	h.auth.now = func() time.Time { return frozen }
	for i := 0; i < 9; i++ {
		if serve(h, request(h, "POST", "/login", form.Encode(), pre)).Code != 401 {
			t.Fatal("login failure")
		}
	}
	throttled := serve(h, request(h, "POST", "/login", form.Encode(), pre))
	if throttled.Code != 429 || throttled.Header().Get("Retry-After") != "2" ||
		csrf(t, throttled.Body.String()) != form.Get("csrf") || namedCookie(throttled, sessionCookie) != nil {
		t.Fatal("throttled sign-in must retain a usable form without granting a session")
	}
	if serve(h, request(h, "GET", "/", "", s)).Code != 200 {
		t.Fatal("login flood blocked existing session")
	}
}

func TestSessionRotationExpiryCapacityAndRestart(t *testing.T) {
	h, token, _ := fixture(t)
	first, _ := signIn(t, h, token)
	second, _ := signIn(t, h, token, first)
	if first.Value == second.Value || serve(h, request(h, "GET", "/", "", first)).Code != 303 {
		t.Fatal("session fixation")
	}
	now := time.Now()
	h.auth.now = func() time.Time { return now }
	now = now.Add(21 * time.Minute)
	if _, ok := h.auth.read(second.Value); ok {
		t.Fatal("idle expiry")
	}
	for i := 0; i < sessionLimit; i++ {
		if _, err := h.auth.login(""); err != nil {
			t.Fatal("capacity filled too early")
		}
	}
	if _, err := h.auth.login(""); err != errBusy {
		t.Fatal("unbounded session count")
	}
	now = now.Add(8 * time.Hour)
	if _, err := h.auth.login(""); err != nil {
		t.Fatal("expired sessions not reclaimed")
	}
	other, _, _ := fixture(t)
	if _, ok := other.auth.read(second.Value); ok {
		t.Fatal("session survived restart")
	}
	pre, _ := h.auth.prelogin()
	if other.auth.validPrelogin(pre, pre) {
		t.Fatal("prelogin survived restart")
	}
}

func TestHonestErrorsEscapingAndBounds(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	w := serve(h, request(h, "GET", "/networks?generation="+strings.Repeat("b", 32)+".1", "", s))
	if w.Code != 410 || !strings.Contains(w.Body.String(), "has expired") {
		t.Fatal("expired generation fallback")
	}
	for _, query := range []string{"?generation=wrong", "?limit=501", "?cursor=x&limit=1", "?token=secret"} {
		if serve(h, request(h, "GET", "/networks"+query, "", s)).Code != 400 {
			t.Fatal("bad query")
		}
	}
	h.backend = readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		return backend.Document{}, backend.ErrConnection
	})
	if w := serve(h, request(h, "GET", "/", "", s)); w.Code != 502 || !strings.Contains(w.Body.String(), "could not provide") {
		t.Fatal("offline Core")
	}
	for i := 0; i < cap(h.slots); i++ {
		h.slots <- struct{}{}
	}
	if serve(h, request(h, "GET", "/", "", s)).Code != 429 {
		t.Fatal("handler admission")
	}
	for i := 0; i < cap(h.slots); i++ {
		<-h.slots
	}
	for _, raw := range []string{strings.Repeat("x", 4097), "csrf=x&token=x&extra=x"} {
		if serve(h, request(h, "POST", "/login", raw)).Code != 403 {
			t.Fatal("form bound")
		}
	}
	// Treat backend names as text even if hostile; never use trusted HTML types.
	h.backend = readerFunc(func(_ context.Context, _ string, _ url.Values) (backend.Document, error) {
		return backend.Document{Version: 1, Observation: &backend.Metadata{Generation: strings.Repeat("a", 32) + ".1"}, Page: &backend.Page{}, InterfaceRows: nil}, nil
	})
	d := viewData{Title: "<script>hostile</script>", Path: "/vpn", Description: "<img src=x onerror=alert(1)>"}
	w = httptest.NewRecorder()
	h.render(w, 200, "page", d)
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>") || strings.Contains(w.Body.String(), "<img src=x") {
		t.Fatal("HTML escape")
	}
}

func TestConcurrentAuthenticatedViews(t *testing.T) {
	h, token, _ := fixture(t)
	s, _ := signIn(t, h, token)
	var wait sync.WaitGroup
	for i := 0; i < 20; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			w := serve(h, request(h, "GET", "/traffic", "", s))
			if w.Code != 200 {
				t.Error("concurrent view")
			}
		}()
	}
	wait.Wait()
}

func TestPublicServerBothLoopbackFamiliesAndShutdown(t *testing.T) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("unprivileged constructor; root has separate refusal")
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0o700)
			if privatefile.Create(dir) != nil {
				t.Fatal("Console credential")
			}
			token, _ := privatefile.Random()
			os.WriteFile(filepath.Join(dir, "management.token"), []byte(token+"\n"), 0o600)
			b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(503)
				fmt.Fprint(w, `{"version":1,"error":{"code":"observation_pending"}}`)
			}))
			defer b.Close()
			client, err := backend.New(dir, strings.TrimPrefix(b.URL, "http://"), "")
			if err != nil {
				t.Fatal(err)
			}
			listener, err := Listen(address)
			if err != nil {
				t.Fatal(err)
			}
			bound := listener.Addr().String()
			server, err := New(listener, client, dir)
			if err != nil {
				listener.Close()
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- server.Serve(ctx) }()
			httpClient := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 5 * time.Second}
			response, err := httpClient.Get("http://" + bound + "/login")
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != 200 || !strings.Contains(string(data), "Sign in to Arxwall") {
				t.Fatal("real login")
			}
			cancel()
			select {
			case <-done:
			case <-time.After(7 * time.Second):
				t.Fatal("shutdown")
			}
			rebound, err := net.Listen("tcp", bound)
			if err != nil {
				t.Fatal("listener leak")
			}
			rebound.Close()
		})
	}
}
func TestRootServerRefusal(t *testing.T) {
	if os.Getuid() != 0 && os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := New(nil, &backend.Client{}, "/private"); err != ErrStartup {
		t.Fatal("root permitted")
	}
}
