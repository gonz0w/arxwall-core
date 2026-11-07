// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

func (s *suite) syntheticRules() (err error) {
	fixtures, e := ruleFixtures()
	if e != nil {
		return errContract
	}
	dir, e := os.MkdirTemp("", "arxwall-rule-fixture-")
	if e != nil {
		return errContract
	}
	defer os.RemoveAll(dir)
	backendDir, consoleDir := filepath.Join(dir, "backend"), filepath.Join(dir, "console")
	if os.Mkdir(backendDir, 0700) != nil || os.Mkdir(consoleDir, 0700) != nil {
		return errContract
	}
	for _, pair := range [][2]string{{s.config.Core, backendDir}, {s.config.Console, consoleDir}} {
		if _, ok := command(s.ctx, pair[0], "init", "--state-dir", pair[1]); !ok {
			return errContract
		}
	}
	backendToken, e := token(backendDir, "management.token")
	if e != nil {
		return errContract
	}
	browserToken, e := token(consoleDir, "console.token")
	if e != nil || browserToken == backendToken {
		return errContract
	}
	var mu sync.Mutex
	var payload []byte
	calls, status := 0, 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+backendToken || r.Header.Get("Origin") != "" || r.Header.Get("HX-Request") != "" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/api/v1/observations/current/pf-rules" && r.URL.Path != "/api/v1/observations/current" {
			w.WriteHeader(404)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		calls++
		if r.URL.Path == "/api/v1/observations/current" {
			_, _ = w.Write(fixtures["summary"])
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	service, e := start(s.ctx, s.config.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", backendDir, "--core-endpoint", strings.TrimPrefix(server.URL, "http://"), "--listen", "127.0.0.1:0")
	if e != nil {
		return errContract
	}
	defer func() {
		if service.stop() != nil {
			err = errContract
		}
	}()
	b := newClient(service.endpoint, "", true)
	b.secrets = []string{backendToken, browserToken}
	if _, e = s.login(b, browserToken); e != nil {
		return errContract
	}
	names := []string{}
	for name := range fixtures {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s.stage = "rules-synthetic-" + name
		v, e := decode(fixtures[name])
		if e != nil {
			return errContract
		}
		path := "/access/rules?limit=1&generation=" + url.QueryEscape(generation(v))
		responseStatus := 200
		if name == "summary" {
			path = "/"
		}
		if name == "unconfigured" {
			path = "/access/rules"
			responseStatus = 501
		}
		mu.Lock()
		payload, status = fixtures[name], responseStatus
		before := calls
		mu.Unlock()
		r, e := b.get(s.ctx, path)
		part, e2 := b.fragment(s.ctx, path)
		mu.Lock()
		twice := calls == before+2
		mu.Unlock()
		if e != nil || e2 != nil || r.status != 200 || part.status != 200 || !twice || !safeHTMLScripts(r.body) || part.header.Get("X-Arxwall-Fragment") != "workspace" || strings.Contains(string(part.body), "<script") || !workspaceParity(r.body, part.body) {
			return errContract
		}
		switch name {
		case "summary":
			if !summary(v) || !strings.Contains(string(r.body), "PF labelled rules") || !strings.Contains(string(r.body), "/access/rules?generation="+generation(v)) {
				return errContract
			}
		case "unconfigured":
			if !strings.Contains(string(r.body), "PF rule observations are not configured") || strings.Contains(string(r.body), "<table>") {
				return errContract
			}
		default:
			if !ruleHTML(r.body, v) || !ruleHTML(part.body, v) {
				return errContract
			}
		}
	}
	v, _ := decode(fixtures["stale"])
	s.stage = "rules-synthetic-future-status"
	obj(v["section"])["latest_status"] = "<script>future</script>"
	data, _ := json.Marshal(v)
	mu.Lock()
	payload, status = data, 200
	mu.Unlock()
	r, e := b.get(s.ctx, "/access/rules?limit=1")
	if e != nil || r.status != 200 || !ruleHTML(r.body, v) {
		return errContract
	}
	// Unknown additive state stays explicit; native qualification itself requires known semantics.
	obj(v["section"])["state"] = "<b>future</b>"
	s.stage = "rules-synthetic-future-state"
	data, _ = json.Marshal(v)
	mu.Lock()
	payload = data
	mu.Unlock()
	r, e = b.get(s.ctx, "/access/rules?limit=1")
	if e != nil || r.status != 200 || !strings.Contains(string(r.body), "unfamiliar collection status") || !strings.Contains(string(r.body), "&lt;b&gt;future&lt;/b&gt;") || strings.Contains(string(r.body), "<b>future</b>") {
		return errContract
	}
	v, _ = decode(fixtures["precision-page"])
	s.stage = "rules-synthetic-malformed"
	items := obj(v["page"])["items"].([]any)
	obj(items[0])["bytes_in"] = json.Number("1")
	data, _ = json.Marshal(v)
	mu.Lock()
	payload = data
	mu.Unlock()
	r, e = b.fragment(s.ctx, "/access/rules?limit=1")
	if e != nil || r.status != 502 || strings.Contains(string(r.body), "<table>") {
		return errContract
	}
	mu.Lock()
	before := calls
	mu.Unlock()
	s.stage = "rules-synthetic-selector-denial"
	for _, path := range []string{"/access/rules?limit=501", "/access/rules?cursor=x&limit=1", "/access/rules?generation=x", "/access/rules?limit=1&limit=2"} {
		r, e = b.get(s.ctx, path)
		if e != nil || r.status != 400 {
			return errContract
		}
	}
	mu.Lock()
	unchanged := calls == before
	mu.Unlock()
	if !unchanged {
		return errContract
	}
	return nil
}
func workspaceParity(full, part []byte) bool {
	body := string(full)
	start, end := strings.Index(body, `<main id="workspace"`), strings.Index(body, `</main>`)
	return start >= 0 && end >= start && body[start:end+len(`</main>`)] == string(part)
}
