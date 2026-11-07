// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

func (s *suite) syntheticPF() (err error) {
	fixtures, e := fixtureDocuments("pf-v1-examples.json")
	if e != nil || len(fixtures) != 4 {
		return errContract
	}
	summaries, e := fixtureDocuments("management-v1-examples.json")
	if e != nil {
		return errContract
	}
	dir, e := os.MkdirTemp("", "arxwall-pf-fixture-")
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
	if e != nil || backendToken == browserToken {
		return errContract
	}
	var mu sync.Mutex
	var payload []byte
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+backendToken {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/observations/current":
			w.Write(summaries["summary"])
		case "/api/v1/observations/current/pf":
			mu.Lock()
			defer mu.Unlock()
			calls++
			w.Write(payload)
		default:
			w.WriteHeader(404)
		}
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
		v, e := decode(fixtures[name])
		if e != nil || !pfSection(v, generation(v)) {
			return errContract
		}
		mu.Lock()
		payload = fixtures[name]
		before := calls
		mu.Unlock()
		r, e := b.get(s.ctx, "/access?generation="+generation(v))
		mu.Lock()
		once := calls == before+1
		mu.Unlock()
		if e != nil || r.status != 200 || !once || !pfHTML(r.body, v) {
			return errContract
		}
	}
	v, _ := decode(fixtures["stale-native-error"])
	obj(v["pf"])["latest_status"] = "<script>future</script>"
	data, _ := json.Marshal(v)
	mu.Lock()
	payload = data
	mu.Unlock()
	r, e := b.get(s.ctx, "/access?generation="+generation(v))
	if e != nil || r.status != 200 || !pfHTML(r.body, v) {
		return errContract
	}
	v, _ = decode(fixtures["ready-precision"])
	obj(obj(v["pf"])["facts"])["state_count"] = json.Number("1")
	data, _ = json.Marshal(v)
	mu.Lock()
	payload = data
	mu.Unlock()
	r, e = b.get(s.ctx, "/access?generation="+generation(v))
	if e != nil || r.status != 502 || strings.Contains(string(r.body), `aria-label="PF observation"`) {
		return errContract
	}
	return nil
}
