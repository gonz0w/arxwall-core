// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

//go:embed assets/console.css assets/console.js assets/htmx.min.js templates/console.html templates/gateway.html templates/change.html
var assets embed.FS
var errBusy = errors.New("Console session capacity reached")
var ErrStartup = errors.New("Console requires unprivileged loopback development startup")

type reader interface {
	Read(context.Context, string, url.Values) (backend.Document, error)
}
type handler struct {
	changes changeClient
	// Only isolated test previews supply the chart distribution.
	trafficPreview *embed.FS
	authority      string
	backend        reader
	auth           *auth
	template       *template.Template
	slots          chan struct{}
}
type Server struct {
	http     *http.Server
	listener net.Listener
}

func Listen(value string) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(value)
	if err != nil || !ap.Addr().IsLoopback() || ap.Addr().Is4In6() || ap.Addr().Zone() != "" {
		return nil, ErrStartup
	}
	return net.Listen("tcp", ap.String())
}
func New(listener net.Listener, client *backend.Client, directory string) (*Server, error) {
	if os.Getuid() == 0 || os.Geteuid() == 0 || client == nil {
		return nil, ErrStartup
	}
	h, err := newHandler(listener, client, directory)
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	return &Server{http: server, listener: &limitedListener{Listener: listener, slots: make(chan struct{}, 64)}}, nil
}
func newHandler(listener net.Listener, b reader, directory string) (*handler, error) {
	if listener == nil || b == nil {
		return nil, ErrStartup
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() || address.Zone != "" {
		return nil, ErrStartup
	}
	client, _ := b.(*backend.Client)
	var changes changeClient
	if client != nil && client.ChangesEnabled() {
		changes = client
	}
	a, err := newAuth(directory, client)
	if err != nil {
		return nil, err
	}
	functions := template.FuncMap{"checkResult": backend.ServiceCheckLabel, "same": func(a, b string) bool { return a == b }, "pfEnabled": func(b *bool) string {
		if b == nil {
			return "Unavailable"
		}
		if *b {
			return "Enabled"
		}
		return "Disabled"
	}, "when": func(t time.Time) string {
		if t.IsZero() {
			return "Unavailable"
		}
		return t.UTC().Format("2006-01-02 15:04:05.999999999 UTC")
	},
		"row": func(title string, s backend.Section) any {
			return struct {
				Title string
				backend.Section
			}{title, s}
		},
		"count": func(n *int) string {
			if n == nil {
				return "Unavailable"
			}
			return stringNumber(*n)
		},
		"mtu": func(n *uint32) string {
			if n == nil {
				return "Unknown"
			}
			return stringNumber(int(*n))
		}, "section": func(s *backend.Section) backend.Section {
			if s == nil {
				return backend.Section{State: "missing", Latest: "not-collected"}
			}
			return *s
		}}
	t, err := template.New("console").Funcs(functions).ParseFS(assets, "templates/console.html", "templates/gateway.html", "templates/change.html")
	if err != nil {
		return nil, ErrStartup
	}
	return &handler{changes: changes, authority: address.String(), backend: b, auth: a, template: t, slots: make(chan struct{}, 32)}, nil
}
func (s *Server) Serve(ctx context.Context) error {
	if ctx.Err() != nil {
		s.listener.Close()
		return ctx.Err()
	}
	done, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(joined)
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if s.http.Shutdown(shutdown) != nil {
				s.http.Close()
			}
		case <-done:
		}
	}()
	err := s.http.Serve(s.listener)
	s.http.Close()
	close(done)
	<-joined
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}
type limitedConn struct {
	net.Conn
	slots chan struct{}
	once  sync.Once
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, slots: l.slots}, nil
		default:
			c.Close()
		}
	}
}
func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}

func headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// no-referrer makes ordinary browser form POSTs send Origin: null.
	// Preserve the same-origin form boundary while suppressing cross-origin referrers.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}
func deny(w http.ResponseWriter, status int) { http.Error(w, http.StatusText(status), status) }
func (h *handler) boundary(r *http.Request) bool {
	if r.Host != h.authority || r.URL.IsAbs() || r.URL.Host != "" || r.URL.EscapedPath() != r.URL.Path {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != "http://"+h.authority || r.Method == http.MethodPost && len(origins) != 1 {
		return false
	}
	if values := r.Header.Values("Sec-Fetch-Site"); len(values) > 1 || len(values) == 1 && values[0] != "same-origin" && values[0] != "none" {
		return false
	}
	return true
}
func form(w http.ResponseWriter, r *http.Request, keys ...string) (url.Values, bool) {
	v, ok := readForm(w, r)
	if !ok || !exactFields(v, keys...) {
		return nil, false
	}
	return v, true
}

func readForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return nil, false
	}
	limit := int64(4096)
	if r.URL.Path == "/access/changes" {
		limit = 1 << 20
	}
	if r.URL.Path == "/networks/setup" {
		// Allow the existing fields plus a URL-encoded 8 KiB original draft.
		limit = 16384 + 3*8192
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if r.ParseForm() != nil {
		return nil, false
	}
	return r.PostForm, true
}
func exactFields(v url.Values, keys ...string) bool {
	if len(v) != len(keys) {
		return false
	}
	for _, key := range keys {
		if len(v[key]) != 1 {
			return false
		}
	}
	return true
}
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	headers(w)
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		deny(w, 429)
		return
	}
	if !h.boundary(r) {
		deny(w, 403)
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		deny(w, 405)
		return
	}
	if r.Method == "GET" && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		deny(w, 400)
		return
	}
	if h.asset(w, r) {
		return
	}
	if r.URL.Path == "/login" {
		h.login(w, r)
		return
	}
	// Browser resource probes (notably favicon.ico) must not redirect to login
	// and replace the signed challenge belonging to the displayed sign-in form.
	switch r.URL.Path {
	case "/", "/networks", "/networks/setup", "/networks/routes", "/traffic", "/system", "/system/services", "/system/checks", "/access", "/access/rules", "/access/changes", "/vpn", "/logout", "/refresh":
	default:
		deny(w, http.StatusNotFound)
		return
	}
	token := cookie(r, sessionCookie)
	s, ok := h.auth.read(token)
	if !ok {
		setCookie(w, sessionCookie, "", -1)
		if fragmentRequest(r) {
			w.Header().Set("HX-Redirect", "/login")
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return
	}
	if r.URL.Path == "/access/changes" {
		h.change(w, r, s)
		return
	}
	if r.URL.Path == "/networks/setup" {
		h.gateway(w, r, s)
		return
	}
	if r.Method == "POST" {
		keys := []string{"csrf"}
		if r.URL.Path == "/refresh" {
			keys = append(keys, "return")
		}
		values, valid := form(w, r, keys...)
		if !valid || len(values.Get("csrf")) != len(s.csrf) || subtle.ConstantTimeCompare([]byte(values.Get("csrf")), []byte(s.csrf)) != 1 {
			deny(w, 403)
			return
		}
		switch r.URL.Path {
		case "/logout":
			h.auth.logout(token)
			setCookie(w, sessionCookie, "", -1)
			http.Redirect(w, r, "/login", 303)
		case "/refresh":
			if _, ok := views[values.Get("return")]; !ok {
				deny(w, 400)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
			defer cancel()
			_, err := h.backend.Read(ctx, "refresh", nil)
			message := "Collection requested. Reload this page to see the next completed observation."
			if err != nil {
				message = "Collection request failed. Existing observations remain unchanged."
			}
			h.auth.notice(token, message)
			http.Redirect(w, r, values.Get("return"), 303)
		default:
			deny(w, 404)
		}
		return
	}
	h.page(w, r, s, h.auth.takeNotice(token))
}
func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		deny(w, 400)
		return
	}
	if r.Method == "GET" {
		value, err := h.auth.prelogin()
		if err != nil {
			deny(w, 503)
			return
		}
		setCookie(w, loginCookie, value, 300)
		h.render(w, 200, "login", viewData{Title: "Sign in", CSRF: value})
		return
	}
	values, ok := form(w, r, "csrf", "token")
	if !ok {
		deny(w, 403)
		return
	}
	if !h.auth.validPrelogin(cookie(r, loginCookie), values.Get("csrf")) {
		h.render(w, http.StatusForbidden, "login", viewData{Title: "Sign in", Error: "This sign-in form is no longer valid. Open a fresh form and enter your Console token again."})
		return
	}
	if !h.auth.allowLogin() {
		w.Header().Set("Retry-After", "2")
		h.render(w, http.StatusTooManyRequests, "login", viewData{Title: "Sign in", CSRF: values.Get("csrf"), Error: "Too many sign-in attempts. Wait a moment and try again."})
		return
	}
	if !h.auth.accepts(values.Get("token")) {
		h.render(w, 401, "login", viewData{Title: "Sign in", CSRF: values.Get("csrf"), Error: "Sign-in failed. Check the local Console token."})
		return
	}
	token, err := h.auth.login(cookie(r, sessionCookie))
	if err != nil {
		deny(w, 503)
		return
	}
	setCookie(w, loginCookie, "", -1)
	setCookie(w, sessionCookie, token, 0)
	http.Redirect(w, r, "/", 303)
}
func (h *handler) render(w http.ResponseWriter, status int, name string, data viewData) {
	data.Operator = h.changes != nil
	var body bytes.Buffer
	if h.template.ExecuteTemplate(&body, name, data) != nil || body.Len() > 2<<20 {
		deny(w, 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(body.Bytes())
}

// Fragment selectors change representation only; authority and queries are checked first.
func fragmentRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && len(r.Header.Values("HX-Request")) == 1 && r.Header.Get("HX-Request") == "true" && len(r.Header.Values("HX-Target")) == 1 && r.Header.Get("HX-Target") == "workspace"
}
func (h *handler) asset(w http.ResponseWriter, r *http.Request) bool {
	media := map[string]string{"/assets/console.css": "text/css", "/assets/console.js": "text/javascript", "/assets/htmx.min.js": "text/javascript"}
	files := &assets
	if h.trafficPreview != nil {
		switch r.URL.Path {
		case "/assets/traffic.js", "/assets/uPlot.iife.min.js":
			files = h.trafficPreview
			media[r.URL.Path] = "text/javascript"
		case "/assets/uPlot.min.css":
			files = h.trafficPreview
			media[r.URL.Path] = "text/css"
		}
	}
	kind, ok := media[r.URL.Path]
	if !ok {
		return false
	}
	if r.Method != http.MethodGet || r.URL.RawQuery != "" {
		deny(w, 400)
		return true
	}
	data, err := files.ReadFile(r.URL.Path[1:])
	if err != nil {
		deny(w, 500)
		return true
	}
	w.Header().Set("Content-Type", kind+"; charset=utf-8")
	w.Write(data)
	return true
}
