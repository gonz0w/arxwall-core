// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
)

// RunNamedChecks owns isolated local processes and credentials. Synthetic reports
// qualify public consumers only; this runner never opens the ntpd helper socket.
func RunNamedChecks(ctx context.Context, c Config) (report Report, err error) {
	if !c.Disposable || os.Getuid() == 0 || os.Geteuid() == 0 || !executable(c.Core) || !executable(c.Control) || !executable(c.Console) {
		return report, errors.New("explicit unprivileged disposable candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: c, stage: namedStages[0], report: Report{Version: 1, Kind: namedKind, Profile: "portable-consumers"}}
	if c.Native {
		release, ok := command(ctx, "/sbin/sysctl", "-n", "kern.osrelease")
		if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || !ok || strings.TrimSpace(string(release)) != "7.9" {
			return report, s.fail()
		}
		s.report.Profile = "openbsd-7.9-amd64"
	}
	dir, e := os.MkdirTemp("", "arxwall-named-consumers-")
	if e != nil {
		return report, s.fail()
	}
	defer os.RemoveAll(dir)
	coreDir, consoleDir := filepath.Join(dir, "core"), filepath.Join(dir, "console")
	for _, pair := range [][2]string{{c.Core, coreDir}, {c.Console, consoleDir}} {
		if os.Mkdir(pair[1], 0700) != nil {
			return report, s.fail()
		}
		if _, ok := command(ctx, pair[0], "init", "--state-dir", pair[1]); !ok {
			return report, s.fail()
		}
	}
	coreToken, e := token(coreDir, "management.token")
	if e != nil {
		return report, s.fail()
	}
	browserToken, e := token(consoleDir, "console.token")
	if e != nil || browserToken == coreToken {
		return report, s.fail()
	}
	s.stage = namedStages[0] + "/core-start"
	core, e := start(ctx, c.Core, "Development API listening on ", "serve", "--development", "--state-dir", coreDir, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer core.kill()
	a := newClient(core.endpoint, coreToken, false)
	s.stage = namedStages[0] + "/core-first-observation"
	v, e := s.wait(a)
	if e != nil {
		return report, s.fail()
	}
	id := generation(v)
	s.stage = namedStages[0] + "/public-check"
	check, e := api(a, ctx, namedResource+"?generation="+id, 200)
	if e != nil || !namedReport(check, id) || obj(check["section"])["state"] != "missing" || obj(check["section"])["latest_status"] != "not-collected" {
		return report, s.fail()
	}
	s.stage = namedStages[0] + "/cli"
	ctl, e := s.cli(coreDir, core.endpoint, true, "--generation", id, "service-checks")
	if e != nil || !sameNamedFacts(check, ctl) {
		return report, s.fail()
	}
	s.stage = namedStages[0] + "/passive-services"
	passive, e := api(a, ctx, serviceResource+"?generation="+id, 200)
	if _, ok := services(passive, id); e != nil || !ok {
		return report, s.fail()
	}
	if _, present := v["service_checks"]; present {
		return report, s.fail()
	}
	s.stage = namedStages[0] + "/console-start"
	console, e := start(ctx, c.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", core.endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer console.kill()
	b := newClient(console.endpoint, "", true)
	b.secrets = []string{coreToken, browserToken}
	s.stage = namedStages[0] + "/console-login"
	if _, e = s.login(b, browserToken); e != nil {
		return report, s.fail()
	}
	s.stage = namedStages[0] + "/console-pinned-workspace"
	path := namedPage + "?generation=" + id
	full, e := b.get(ctx, path)
	part, e2 := b.fragment(ctx, path)
	if e != nil || e2 != nil || full.status != 200 || part.status != 200 || part.header.Get("X-Arxwall-Fragment") != "workspace" || !namedHTML(full.body, check) || !namedHTML(part.body, check) {
		s.stage += fmt.Sprintf("/full-%d-fragment-%d-oracle-%t-%t", full.status, part.status, namedHTML(full.body, check), namedHTML(part.body, check))
		return report, s.fail()
	}
	s.pass(namedStages[0])
	s.stage = namedStages[1]
	for _, tc := range []struct {
		method, path, body string
		headers            http.Header
		status             int
	}{
		{"HEAD", namedResource, "", nil, 405}, {"GET", namedResource, "x", nil, 400},
		{"GET", namedResource, "", http.Header{"Host": {"foreign.invalid"}}, 403},
	} {
		r, e := a.request(ctx, tc.method, tc.path, tc.body, tc.headers)
		if e != nil || r.status != tc.status {
			return report, s.fail()
		}
	}
	for _, target := range []string{namedResource + "?", namedResource + "?name=ntpd", namedResource + "?probe=health", namedResource + "?target=example.invalid", namedResource + "?pid=1", namedResource + "?limit=1", namedResource + "?cursor=x", namedResource + "?generation=x", namedResource + "?%67eneration=" + id, namedResource + "?generation=" + id + "&generation=" + id, namedResource + "?generation=" + id + "&"} {
		r, e := a.get(ctx, target)
		if e != nil || r.status != 400 {
			return report, s.fail()
		}
	}
	for _, secret := range []string{"", browserToken, "invalid"} {
		unauthorized := newClient(core.endpoint, secret, false)
		r, e := unauthorized.get(ctx, namedResource)
		if e != nil || r.status != 401 {
			return report, s.fail()
		}
	}
	s.pass(s.stage)
	if e = s.namedSynthetic(coreDir, consoleDir, coreToken, browserToken); e != nil {
		return report, s.fail()
	}
	s.stage = namedStages[7]
	if console.stop() != nil || core.stop() != nil {
		return report, s.fail()
	}
	s.pass(s.stage)
	return s.report, nil
}
func sameNamedFacts(a, b object) bool {
	return generation(a) == generation(b) && reflect.DeepEqual(a["section"], b["section"]) && reflect.DeepEqual(a["checks"], b["checks"]) && a["scope"] == b["scope"]
}

func (s *suite) namedSynthetic(coreDir, consoleDir, coreToken, browserToken string) (err error) {
	vectors, e := namedVectors()
	summaries, e2 := fixtureDocuments("management-v1-examples.json")
	if e != nil || e2 != nil {
		return errContract
	}
	var mu sync.Mutex
	var payload []byte
	status, calls, refreshes := 200, 0, 0
	expected := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" && r.URL.Path == "/api/v1/refresh" && r.URL.RawQuery == "" && r.Header.Get("Authorization") == "Bearer "+coreToken && r.Header.Get("X-Arxwall-Request") == "1" {
			mu.Lock()
			refreshes++
			mu.Unlock()
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"version":1,"result":"scheduled"}`))
			return
		}
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+coreToken || r.Header.Get("Origin") != "" || r.Header.Get("HX-Request") != "" || r.Header.Get("HX-Target") != "" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/api/v1/observations/current" {
			_, _ = w.Write(summaries["summary"])
			return
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		if r.URL.RequestURI() != expected {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	endpoint := strings.TrimPrefix(server.URL, "http://")
	product, e := start(s.ctx, s.config.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return errContract
	}
	defer func() {
		if product.stop() != nil {
			err = errContract
		}
	}()
	b := newClient(product.endpoint, "", true)
	b.secrets = []string{coreToken, browserToken}
	if _, e = s.login(b, browserToken); e != nil {
		return errContract
	}
	selectBody := func(data []byte, code int, target string) int {
		mu.Lock()
		defer mu.Unlock()
		payload, status, expected = data, code, target
		return calls
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return calls }
	s.stage = namedStages[2]
	for _, v := range vectors {
		doc, e := decode(v.Response)
		u, e2 := url.Parse(v.Target)
		if e != nil || e2 != nil {
			return errContract
		}
		selection := u.Query().Get("generation")
		if v.Status == 200 {
			selection = generation(doc)
			if !namedReport(doc, selection) {
				return errContract
			}
		}
		target := namedResource
		args := []string{"--state-dir", coreDir, "--endpoint", endpoint}
		if validGeneration(selection) {
			target += "?generation=" + selection
			args = append(args, "--generation", selection)
		}
		// Preserve deliberate whitespace too: CLI promises one original response.
		data := append(append([]byte(" \n"), v.Response...), '\n')
		before := selectBody(data, v.Status, target)
		out, ok := command(s.ctx, s.config.Control, append(args, "service-checks")...)
		if ok != (v.Status == 200) || !bytes.Equal(out, data) || count() != before+1 {
			return errContract
		}
	}
	s.pass(s.stage)
	s.stage = namedStages[3]
	for _, v := range vectors {
		doc, _ := decode(v.Response)
		u, _ := url.Parse(v.Target)
		target := namedResource
		path := namedPage
		if v.Status == 200 {
			target += "?generation=" + generation(doc)
			path += "?generation=" + generation(doc)
		} else if u.RawQuery != "" || u.ForceQuery {
			path += "?" + u.RawQuery
			if u.Query().Get("generation") != "" {
				target += "?generation=" + u.Query().Get("generation")
			}
		}
		before := selectBody(v.Response, v.Status, target)
		full, e := b.get(s.ctx, path)
		part, e2 := b.fragment(s.ctx, path)
		want, reads := v.Status, 2
		code := text(obj(doc["error"])["code"])
		if v.Status == 404 {
			want = 200
		}
		if v.Status == 400 {
			reads = 0
		}
		if e != nil || e2 != nil || full.status != want || part.status != want || count() != before+reads {
			return errContract
		}
		if v.Status == 400 {
			continue
		}
		if !workspaceParity(full.body, part.body) || part.header.Get("X-Arxwall-Fragment") != "workspace" {
			return errContract
		}
		if v.Status == 200 {
			if !namedHTML(full.body, doc) || !namedHTML(part.body, doc) {
				return errContract
			}
		} else if !namedFailureHTML(full.body, code) || !namedFailureHTML(part.body, code) {
			return errContract
		}
	}
	s.pass(s.stage)
	s.stage = namedStages[4]
	before := count()
	for _, q := range []string{"?", "?limit=1", "?check=ntpd.clock-synchronized", "?generation=x", "?%67eneration=0123456789abcdef0123456789abcdef.1"} {
		for _, fragment := range []bool{false, true} {
			var r response
			var e error
			if fragment {
				r, e = b.fragment(s.ctx, namedPage+q)
			} else {
				r, e = b.get(s.ctx, namedPage+q)
			}
			if e != nil || r.status != 400 {
				return errContract
			}
		}
	}
	unauth := newClient(product.endpoint, "", false)
	r, e := unauth.fragment(s.ctx, namedPage)
	if e != nil || r.status != 401 {
		return errContract
	}
	r, e = b.request(s.ctx, "GET", namedPage, "", http.Header{"Host": {"foreign.invalid"}})
	if e != nil || r.status != 403 {
		return errContract
	}
	for _, args := range [][]string{{"--limit", "1", "service-checks"}, {"--cursor", "x", "service-checks"}, {"service-checks", "ntpd"}} {
		out, ok := command(s.ctx, s.config.Control, append([]string{"--state-dir", coreDir, "--endpoint", endpoint}, args...)...)
		if ok || len(out) != 0 {
			return errContract
		}
	}
	if count() != before {
		return errContract
	}
	// The shared refresh must use only the existing fixed scheduling endpoint.
	r, e = b.form(s.ctx, "/refresh", url.Values{"csrf": {csrfFromPage(s, b)}, "return": {namedPage}})
	if e != nil || r.status != 303 || r.header.Get("Location") != namedPage {
		return errContract
	}
	mu.Lock()
	refreshed := refreshes == 1 && calls == before
	mu.Unlock()
	if !refreshed {
		return errContract
	}
	s.pass(s.stage)
	s.stage = namedStages[5]
	for _, field := range []string{"state", "latest_status", "result"} {
		var v object
		// Select a stale successful vector by semantics, never array ordering.
		for _, candidate := range vectors {
			d, _ := decode(candidate.Response)
			if obj(d["section"])["state"] == "stale" {
				v = d
				break
			}
		}
		if field == "result" {
			obj(v["checks"].([]any)[0])[field] = "<script>future</script>"
		} else {
			obj(v["section"])[field] = "<script>future</script>"
		}
		data, _ := json.Marshal(v)
		before = selectBody(data, 200, namedResource+"?generation="+generation(v))
		r, e = b.get(s.ctx, namedPage+"?generation="+generation(v))
		if e != nil || r.status != 200 || count() != before+1 || !namedHTML(r.body, v) || strings.Contains(string(r.body), "<script>future") {
			return errContract
		}
	}
	s.pass(s.stage)
	s.stage = namedStages[6]
	for _, mutate := range namedMutations() {
		v, _ := decode(vectors[0].Response)
		mutate(v)
		if namedReport(v, "") {
			return errContract
		}
		data, _ := json.Marshal(v)
		before = selectBody(data, 200, namedResource+"?generation="+generation(v))
		r, e = b.fragment(s.ctx, namedPage+"?generation="+generation(v))
		if e != nil || r.status != 502 || count() != before+1 || !namedFailureHTML(r.body, "connection_unavailable") {
			return errContract
		}
	}
	before = selectBody(vectors[0].Response, 200, namedResource+"?generation=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.1")
	r, e = b.get(s.ctx, namedPage+"?generation=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.1")
	if e != nil || r.status != 502 || count() != before+1 || !namedFailureHTML(r.body, "connection_unavailable") {
		return errContract
	}
	server.Close()
	r, e = b.fragment(s.ctx, namedPage)
	if e != nil || r.status != 502 || !namedFailureHTML(r.body, "connection_unavailable") {
		return errContract
	}
	s.pass(s.stage)
	return nil
}
func csrfFromPage(s *suite, b *client) string {
	r, e := b.get(s.ctx, "/")
	if e != nil || r.status != 200 {
		return ""
	}
	return csrf(r.body)
}
