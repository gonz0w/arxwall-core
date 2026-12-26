// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gonz0w/arxwall-core/internal/observation"
)

var ErrListener = errors.New("management requires a literal loopback listener")
var ErrIdentity = errors.New("management refuses root")

// Listen refuses hostnames, wildcard addresses and non-loopback destinations.
// Port zero is allowed for disposable component tests; no product port is fixed.
func Listen(address string) (net.Listener, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().IsLoopback() || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
		return nil, ErrListener
	}
	return net.Listen("tcp", ap.String())
}

type provider interface {
	Read(observation.ID) (observation.View, error)
	Traffic(observation.ID, string) (observation.TrafficHistory, error)
	Refresh() observation.RefreshResult
	PFConfigured() bool
	PFRulesConfigured() bool
}
type Server struct {
	http     *http.Server
	listener net.Listener
}

// NewServer binds the machine-client boundary to the actual listener authority.
// It accepts no browser cookie or native selector. Serve must be explicitly run
// by an unprivileged owner; this component installs no daemon or confinement.
func NewServer(listener net.Listener, cache *observation.Cache, credential Credential) (*Server, error) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return nil, ErrIdentity
	}
	if cache == nil {
		return nil, ErrListener
	}
	return newServer(listener, cache, credential)
}
func newServer(listener net.Listener, p provider, credential Credential) (*Server, error) {
	if listener == nil || !credential.valid {
		return nil, ErrListener
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || addr.Zone != "" {
		return nil, ErrListener
	}
	limited := &limitedListener{Listener: listener, slots: make(chan struct{}, 64)}
	h := &handler{authority: addr.String(), credential: credential, source: p, slots: make(chan struct{}, 32), failures: bucket{tokens: 20, capacity: 20, rate: 2, updated: time.Now()}, refreshes: bucket{tokens: 6, capacity: 6, rate: 0.6, updated: time.Now()}}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	return &Server{http: server, listener: limited}, nil
}
func (s *Server) Serve(ctx context.Context) error {
	if ctx.Err() != nil {
		s.listener.Close()
		return ctx.Err()
	}
	finished := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if s.http.Shutdown(shutdown) != nil {
				s.http.Close()
			}
		case <-finished:
		}
	}()
	err := s.http.Serve(s.listener)
	s.http.Close()
	close(finished)
	<-shutdownDone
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
	once  sync.Once
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: conn, slots: l.slots}, nil
		default:
			conn.Close()
		}
	}
}
func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}

type bucket struct {
	mu             sync.Mutex
	tokens         float64
	updated        time.Time
	capacity, rate float64
}

func (b *bucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if elapsed := now.Sub(b.updated).Seconds(); elapsed > 0 {
		b.tokens = min(b.capacity, b.tokens+elapsed*b.rate)
		b.updated = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type handler struct {
	changes    *changeRelay
	planner    *Planner // nil unless explicitly composed by NewPlanningServer
	authority  string
	credential Credential
	source     provider
	slots      chan struct{}
	failures   bucket
	refreshes  bucket
}
type apiError struct {
	Version int          `json:"version"`
	Error   errorDetails `json:"error"`
}
type errorDetails struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func send(w http.ResponseWriter, status int, value any) {
	var body bytes.Buffer
	err := json.NewEncoder(&body).Encode(value)
	if err != nil || body.Len() > 2<<20 {
		status = http.StatusInternalServerError
		body.Reset()
		_ = json.NewEncoder(&body).Encode(apiError{1, errorDetails{"response_limit", "Response unavailable."}})
	}
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}
func deny(w http.ResponseWriter, status int, code, message string) {
	send(w, status, apiError{1, errorDetails{code, message}})
}
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		deny(w, 429, "busy", "Management is busy.")
		return
	}
	if r.Host != h.authority || r.URL.IsAbs() || r.URL.Host != "" {
		deny(w, 403, "invalid_authority", "Request authority refused.")
		return
	}
	for _, header := range []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"} {
		if _, present := r.Header[http.CanonicalHeaderKey(header)]; present {
			deny(w, 403, "browser_request_refused", "Use an authenticated backend client.")
			return
		}
	}
	if h.changes != nil && r.URL.Path == "/api/v1/firewall-change" {
		h.serveChange(w, r)
		return
	}
	if h.planner != nil && r.URL.Path == planningAuthorityPath {
		h.serveAuthority(w, r)
		return
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || !h.credential.accepts(strings.TrimPrefix(auth[0], "Bearer ")) {
		if !h.failures.allow(time.Now()) {
			w.Header().Set("Retry-After", "1")
			deny(w, 429, "authentication_throttled", "Authentication temporarily throttled.")
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer realm=\"arxwall\"")
		deny(w, 401, "unauthorized", "Authentication required.")
		return
	}
	if r.URL.Path == "/api/v1/gateway-review" {
		serveGatewayReview(w, r)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.EscapedPath() != r.URL.Path {
		deny(w, 400, "invalid_request", "Request form refused.")
		return
	}
	path := r.URL.Path
	method := http.MethodGet
	if path == "/api/v1/refresh" {
		method = http.MethodPost
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		deny(w, 405, "method_not_allowed", "Method refused.")
		return
	}
	if path == "/api/v1/refresh" {
		if r.URL.RawQuery != "" || len(r.Header.Values("X-Arxwall-Request")) != 1 || r.Header.Get("X-Arxwall-Request") != "1" {
			deny(w, 400, "invalid_request", "Refresh requires the backend request marker.")
			return
		}
		if !h.refreshes.allow(time.Now()) {
			w.Header().Set("Retry-After", "2")
			deny(w, 429, "refresh_throttled", "Refresh temporarily throttled.")
			return
		}
		result := h.source.Refresh()
		if result == observation.Stopped {
			deny(w, 503, "scheduler_stopped", "Collection scheduler is unavailable.")
			return
		}
		send(w, 202, struct {
			Version int                       `json:"version"`
			Result  observation.RefreshResult `json:"result"`
		}{1, result})
		return
	}
	if path == "/api/v1/status" {
		if r.URL.RawQuery != "" {
			deny(w, 400, "invalid_query", "Query refused.")
			return
		}
		v, err := h.source.Read(observation.ID{})
		if err != nil && !errors.Is(err, observation.ErrPending) {
			deny(w, 503, "observation_unavailable", "Observation unavailable.")
			return
		}
		var m *metadata
		if err == nil {
			value := meta(v)
			m = &value
		}
		send(w, 200, struct {
			Version      int             `json:"version"`
			Pending      bool            `json:"pending"`
			Collecting   bool            `json:"collecting"`
			Stopped      bool            `json:"stopped"`
			Observation  *metadata       `json:"observation"`
			Capabilities map[string]bool `json:"implemented"`
		}{1, err != nil, v.Collecting, v.Stopped, m, map[string]bool{"inventory": true, "pf": h.source.PFConfigured(), "counter_history": true, "pf_rules": h.source.PFRulesConfigured()}})
		return
	}
	resource := strings.TrimPrefix(path, "/api/v1/observations/current")
	switch resource {
	case "", "/interfaces", "/counters", "/routes", "/pf", "/history", "/pf-rules", "/services", "/service-checks", "/service-readiness":
	default:
		deny(w, 404, "not_found", "Resource not found.")
		return
	}
	if !strings.HasPrefix(path, "/api/v1/observations/current") {
		deny(w, 404, "not_found", "Resource not found.")
		return
	}
	if resource == "/history" {
		h.history(w, r.URL.RawQuery)
		return
	}
	paged := resource == "/interfaces" || resource == "/counters" || resource == "/routes" || resource == "/pf-rules"
	sel, err := selectPage(r.URL.RawQuery, resource, paged)
	if resource == "/services" || resource == "/service-checks" || resource == "/service-readiness" {
		sel, err = selectServices(r.URL.RawQuery)
		if r.URL.ForceQuery {
			err = errQuery
		}
	}
	if err != nil {
		deny(w, 400, "invalid_query", "Query refused.")
		return
	}
	if resource == "/pf" && !h.source.PFConfigured() {
		deny(w, 501, "not_implemented", "PF management integration is not implemented.")
		return
	}
	if resource == "/pf-rules" && !h.source.PFRulesConfigured() {
		deny(w, 501, "not_implemented", "PF rule integration is not configured.")
		return
	}
	v, err := h.source.Read(sel.id)
	if errors.Is(err, observation.ErrExpired) {
		deny(w, 410, "generation_expired", "Observation generation expired.")
		return
	}
	if errors.Is(err, observation.ErrPending) {
		deny(w, 503, "observation_pending", "First observation is pending.")
		return
	}
	if err != nil {
		deny(w, 503, "observation_unavailable", "Observation unavailable.")
		return
	}
	switch resource {
	case "":
		send(w, 200, summarize(v, h.source.PFConfigured(), h.source.PFRulesConfigured()))
	case "/interfaces":
		values := []iface{}
		if v.Interfaces.Facts != nil {
			for _, i := range *v.Interfaces.Facts {
				addresses := []address{}
				for _, a := range i.Addresses {
					addresses = append(addresses, address{a.IP, a.PrefixLength})
				}
				values = append(values, iface{i.Name, i.Index, i.Flags, i.MTU, i.RoutingDomain, addresses})
			}
		}
		page, err := makePage(values, v.Interfaces.Facts != nil, sel, v.ID, resource)
		if err != nil {
			deny(w, 400, "invalid_query", "Page boundary refused.")
			return
		}
		send(w, 200, listResponse[iface]{1, meta(v), sectionOf(v.Interfaces, len(values)), page})
	case "/counters":
		values := []counter{}
		if v.Counters.Facts != nil {
			for _, c := range *v.Counters.Facts {
				values = append(values, counter{c.Name, c.MTU, c.ReceivedBytes, c.SentBytes})
			}
		}
		page, err := makePage(values, v.Counters.Facts != nil, sel, v.ID, resource)
		if err != nil {
			deny(w, 400, "invalid_query", "Page boundary refused.")
			return
		}
		send(w, 200, listResponse[counter]{1, meta(v), sectionOf(v.Counters, len(values)), page})
	case "/routes":
		h.routes(w, v, sel, resource)
	case "/pf-rules":
		h.rulePage(w, v, sel, resource)
	case "/service-readiness":
		send(w, 200, readinessOf(v))
	case "/service-checks":
		send(w, 200, serviceChecksOf(v))
	case "/services":
		send(w, 200, servicesOf(v))
	case "/pf":
		send(w, 200, struct {
			Version     int       `json:"version"`
			Observation metadata  `json:"observation"`
			PF          pfSection `json:"pf"`
		}{1, meta(v), pfOf(v.PF)})
	}
}
