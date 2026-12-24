// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

func historyPath(name, id string) string {
	return "/api/v1/observations/current/history?" + url.Values{"interface": {name}, "generation": {id}}.Encode()
}
func historyBrowserPath(name, id string) string {
	return "/traffic?" + url.Values{"interface": {name}, "generation": {id}}.Encode()
}
func apiFailure(v object, code string) bool { return obj(v["error"])["code"] == code }
func (s *suite) nextObservation(c *client, previous string) (object, error) {
	if !refreshObservation(s.ctx, c) {
		return nil, errContract
	}
	until := time.Now().Add(90 * time.Second)
	for time.Now().Before(until) {
		v, e := api(c, s.ctx, "/api/v1/observations/current", 200)
		if e != nil || !summary(v) {
			return nil, errContract
		}
		if generation(v) != previous && obj(v["observation"])["collecting"] == false {
			return v, nil
		}
		select {
		case <-s.ctx.Done():
			return nil, errContract
		case <-time.After(250 * time.Millisecond):
		}
	}
	return nil, errContract
}
func (s *suite) historySelectors(a, b *client, id string) bool {
	for _, query := range []string{"", "interface=", "interface=em0&interface=em1", "interface=em0&limit=1", "interface=em0&cursor=x", "interface=%00", "interface=%FF", "interface=em0&generation=bad", "interface=em0&extra=x"} {
		v, e := api(a, s.ctx, "/api/v1/observations/current/history?"+query, 400)
		if e != nil || !apiFailure(v, "invalid_query") {
			return false
		}
	}
	unauth := newClient(strings.TrimPrefix(a.base, "http://"), "", false)
	v, e := api(unauth, s.ctx, historyPath("lo0", id), 401)
	if e != nil || !apiFailure(v, "unauthorized") {
		return false
	}
	for _, query := range []string{"interface=", "interface=em0&limit=1", "interface=em0&interface=em1", "interface=%00"} {
		r, e := b.get(s.ctx, "/traffic?"+query)
		if e != nil || r.status != 400 || strings.Contains(string(r.body), "<svg") {
			return false
		}
	}
	return true
}
func (s *suite) rawCounterOracle(a *client, points []object, name string) bool {
	if len(points) < 2 {
		return false
	}
	pair := points[len(points)-2:]
	if !continuousPair(pair[0], pair[1]) {
		return false
	}
	for _, p := range pair {
		id := text(p["generation"])
		for _, resource := range []string{"counters", "interfaces"} {
			v, e := api(a, s.ctx, "/api/v1/observations/current/"+resource+"?"+url.Values{"generation": {id}, "limit": {"500"}}.Encode(), 200)
			if e != nil {
				return false
			}
			rows, next, e := page(v, resource, id)
			if e != nil || next != "" {
				return false
			}
			if resource == "counters" {
				section := obj(v["section"])
				if section["latest_status"] != p["counter_status"] || section["attempt_started"] != p["counter_started"] || section["attempt_completed"] != p["counter_completed"] {
					return false
				}
			} else {
				section := obj(v["section"])
				if section["latest_status"] != p["interface_status"] || section["attempt_started"] != p["interface_started"] || section["attempt_completed"] != p["interface_completed"] {
					return false
				}
			}
			found := false
			for _, row := range rows {
				if row["name"] != name {
					continue
				}
				if found {
					return false
				}
				found = true
				if resource == "counters" {
					for _, key := range []string{"received_bytes", "sent_bytes"} {
						if row[key] != obj(p["totals"])[key] {
							return false
						}
					}
				} else {
					for _, key := range []string{"index", "mtu", "routing_domain", "flags"} {
						if row[key] != obj(p["identity"])[key] {
							return false
						}
					}
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}
func (s *suite) historyPublic(a, b *client, coreDir string) (string, error) {
	v, e := s.nextObservation(a, "")
	if e != nil {
		return "", errContract
	}
	id := generation(v)
	status, e := api(a, s.ctx, "/api/v1/status", 200)
	if e != nil || obj(status["implemented"])["counter_history"] != true {
		return "", errContract
	}
	missing := "arxwall-unobserved-fixture"
	notObserved, e := api(a, s.ctx, historyPath(missing, id), 404)
	if e != nil || !apiFailure(notObserved, "interface_not_observed") {
		return "", errContract
	}
	fromCLI, e := s.cli(coreDir, strings.TrimPrefix(a.base, "http://"), false, "--interface", missing, "--generation", id, "history")
	if e != nil || !apiFailure(fromCLI, "interface_not_observed") {
		return "", errContract
	}
	r, e := b.get(s.ctx, historyBrowserPath(missing, id))
	if e != nil || r.status != 404 || htmlGeneration(r.body) != "" || strings.Contains(string(r.body), "<svg") {
		return "", errContract
	}
	// Portable unsupported collection has no interface history; absence is success
	// for that profile, never a substituted zero series or native-rate pass.
	if !s.config.Native {
		counters, e := api(a, s.ctx, "/api/v1/observations/current/counters?generation="+url.QueryEscape(id), 200)
		if e != nil {
			return "", errContract
		}
		rows, _, e := page(counters, "counters", id)
		if e != nil || len(rows) != 0 || obj(counters["section"])["state"] != "missing" {
			return "", errContract
		}
		s.pass("history-public-api-cli-and-cache")
		return missing, nil
	}
	latest, e := s.nextObservation(a, id)
	if e != nil {
		return "", errContract
	}
	id = generation(latest)
	name := "lo0" // Explicit isolated native management-loopback interface.
	h, e := api(a, s.ctx, historyPath(name, id), 200)
	if e != nil {
		return "", errContract
	}
	points, e := history(h, name, id)
	if e != nil || len(points) < 2 {
		return "", errContract
	}
	fromCLI, e = s.cli(coreDir, strings.TrimPrefix(a.base, "http://"), true, "--interface", name, "--generation", id, "history")
	if e != nil || !observation(fromCLI, id) || !reflect.DeepEqual(h["history"], fromCLI["history"]) {
		return "", errContract
	}
	r, e = b.get(s.ctx, historyBrowserPath(name, id))
	if e != nil || r.status != 200 || !historyHTML(r.body, h) {
		return "", errContract
	}
	if !s.rawCounterOracle(a, points, name) {
		return "", errContract
	}
	// A later refresh cannot add points to this already selected history window.
	if _, e = s.nextObservation(a, id); e != nil {
		return "", errContract
	}
	pinned, e := api(a, s.ctx, historyPath(name, id), 200)
	if e != nil || !reflect.DeepEqual(h["history"], pinned["history"]) {
		return "", errContract
	}
	s.pass("history-public-api-cli-and-cache")
	s.pass("history-native-counter-page-oracle")

	// Inspect the last complete pair from the original generation after Core
	// advances. Both representations must still agree with the cached history.
	selection := url.Values{"interface": {name}, "generation": {id},
		"interval": {text(points[len(points)-1]["generation"])}}
	path := "/traffic?" + selection.Encode()
	s.stage = "history-native-pinned-interval/full"
	full, e := b.get(s.ctx, path)
	if e != nil || !strings.Contains(string(full.body), localEnhancement) || !pinnedHistoryDetail(full, h, selection) {
		return "", errContract
	}
	s.stage = "history-native-pinned-interval/fragment"
	part, e := b.fragment(s.ctx, path)
	if e != nil || !workspaceFragment(part) || !pinnedHistoryDetail(part, h, selection) {
		return "", errContract
	}
	s.pass("history-native-pinned-interval-full-and-fragment")
	return name, nil
}

func pinnedHistoryDetail(r response, v object, selection url.Values) bool {
	return r.status == 200 && historyHTML(r.body, v) &&
		trafficSummaryHTML(r.body, v, time.Time{}, time.Time{}) &&
		trafficLinksHTML(r.body, v, selection) &&
		strings.Contains(string(r.body), `Right-hand source generation <code>`+selection.Get("interval")+`</code>`)
}

// syntheticHistory starts the actual selected Console against an owned fixed
// public fixture server. It never invokes Core collectors or production DTOs.
func (s *suite) syntheticHistory() (err error) {
	stage := s.stage
	defer func() {
		if err == nil {
			s.stage = stage
		}
	}()
	examples, e := fixtureDocuments("history-v1-examples.json")
	if e != nil || len(examples) != 7 {
		return errContract
	}
	summaries, e := fixtureDocuments("management-v1-examples.json")
	if e != nil {
		return errContract
	}
	dir, e := os.MkdirTemp("", "arxwall-history-fixture-")
	if e != nil {
		return errContract
	}
	defer os.RemoveAll(dir)
	backendDir, consoleDir := filepath.Join(dir, "backend"), filepath.Join(dir, "console")
	if os.Mkdir(backendDir, 0700) != nil || os.Mkdir(consoleDir, 0700) != nil {
		return errContract
	}
	if _, ok := command(s.ctx, s.config.Core, "init", "--state-dir", backendDir); !ok {
		return errContract
	}
	if _, ok := command(s.ctx, s.config.Console, "init", "--state-dir", consoleDir); !ok {
		return errContract
	}
	backendToken, e := token(backendDir, "management.token")
	if e != nil {
		return errContract
	}
	browserToken, e := token(consoleDir, "console.token")
	if e != nil || backendToken == browserToken {
		return errContract
	}
	var mu sync.RWMutex
	payload := []byte(nil)
	var pinned string
	calls := 0
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+backendToken {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/observations/current":
			w.Write(summaries["summary"])
		case "/api/v1/observations/current/history":
			mu.Lock()
			defer mu.Unlock()
			calls++
			q := r.URL.Query()
			if pinned != "" && (len(q["generation"]) != 1 || q.Get("generation") != pinned || len(q["interface"]) != 1 || q.Get("interface") != "em0") {
				w.WriteHeader(400)
				return
			}
			for key := range q {
				if key != "interface" && key != "generation" {
					w.WriteHeader(400)
					return
				}
			}
			w.Write(payload)
		default:
			w.WriteHeader(404)
		}
	}))
	defer fixture.Close()
	endpoint := strings.TrimPrefix(fixture.URL, "http://")
	service, e := start(s.ctx, s.config.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", backendDir, "--core-endpoint", endpoint, "--listen", "127.0.0.1:0")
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
	for name, data := range ordinaryWindowFixtures(examples) {
		examples[name] = data
	}
	names := make([]string, 0, len(examples))
	for name := range examples {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s.stage = stage + "/" + name + "/envelope"
		v, e := decode(examples[name])
		if e != nil {
			return errContract
		}
		if _, e = history(v, "em0", generation(v)); e != nil {
			return errContract
		}
		mu.Lock()
		payload = examples[name]
		pinned = generation(v)
		before := calls
		mu.Unlock()
		s.stage = stage + "/" + name + "/history-cli"
		cli, err := s.cli(backendDir, endpoint, true, "--interface", "em0", "--generation", generation(v), "history")
		mu.RLock()
		readOnce := calls == before+1
		mu.RUnlock()
		if err != nil || !readOnce || !reflect.DeepEqual(cli, v) {
			return errContract
		}
		before++
		r, e := b.get(s.ctx, historyBrowserPath("em0", generation(v)))
		mu.RLock()
		once := calls == before+1
		mu.RUnlock()
		s.stage = stage + "/" + name + "/full"
		if e != nil || r.status != 200 || !once {
			return errContract
		}
		s.stage += "/chart-table"
		if !historyHTML(r.body, v) {
			return errContract
		}
		s.stage = stage + "/" + name + "/summary"
		if !trafficSummaryHTML(r.body, v, time.Time{}, time.Time{}) {
			return errContract
		}
		s.stage = stage + "/" + name + "/links"
		if !trafficLinksHTML(r.body, v, nil) {
			return errContract
		}
		s.stage = stage + "/" + name + "/fragment"
		if strings.Contains(string(r.body), localEnhancement) {
			part, err := b.fragment(s.ctx, historyBrowserPath("em0", generation(v)))
			mu.RLock()
			once = calls == before+2
			mu.RUnlock()
			if err != nil || !once || part.status != 200 || !workspaceFragment(part) || !historyHTML(part.body, v) || !trafficSummaryHTML(part.body, v, time.Time{}, time.Time{}) || !trafficLinksHTML(part.body, v, nil) {
				return errContract
			}
		}

		s.stage = stage + "/" + name + "/source-selection"
		for _, point := range obj(v["history"])["samples"].([]any) {
			q := url.Values{"interface": {"em0"}, "generation": {generation(v)}, "interval": {text(obj(point)["generation"])}}
			mu.RLock()
			before := calls
			mu.RUnlock()
			selected, err := b.get(s.ctx, "/traffic?"+q.Encode())
			mu.RLock()
			once := calls == before+1
			mu.RUnlock()
			if err != nil || !once || !pinnedHistoryDetail(selected, v, q) {
				return errContract
			}
		}
		if name == "ordinary-window-weighted" {
			s.stage = stage + "/" + name + "/window"
			origin := timeValue(obj(obj(v["history"])["samples"].([]any)[0])["counter_completed"])
			for _, end := range []time.Time{origin.Add(25 * time.Second), origin.Add(30 * time.Second)} {
				start := origin.Add(5 * time.Second)
				q := url.Values{"interface": {"em0"}, "generation": {generation(v)}, "start": {start.Format(time.RFC3339Nano)}, "end": {end.Format(time.RFC3339Nano)}}
				if end.Equal(origin.Add(30 * time.Second)) {
					q.Set("interval", generation(v))
				}
				var fullWorkspace string
				for _, fragment := range []bool{false, true} {
					mu.RLock()
					before := calls
					mu.RUnlock()
					var result response
					if fragment {
						result, e = b.fragment(s.ctx, "/traffic?"+q.Encode())
					} else {
						result, e = b.get(s.ctx, "/traffic?"+q.Encode())
					}
					mu.RLock()
					once := calls == before+1
					mu.RUnlock()
					if e != nil || result.status != 200 || !once || !historyWindowHTML(result.body, v, start, end) || !trafficSummaryHTML(result.body, v, start, end) || !trafficLinksHTML(result.body, v, q) {
						return errContract
					}
					body := string(result.body)
					if !fragment {
						a, b := strings.Index(body, `<main id="workspace"`), strings.Index(body, `</main>`)
						if a < 0 || b < a {
							return errContract
						}
						fullWorkspace = body[a : b+len(`</main>`)]
					} else if body != fullWorkspace {
						return errContract
					}
					if fragment && !workspaceFragment(result) {
						return errContract
					}
					if q.Has("interval") && !strings.Contains(string(result.body), `aria-label="Selected source interval"`) {
						return errContract
					}
				}
			}
			// These invalid selections intentionally request the current generation.
			mu.Lock()
			pinned = ""
			mu.Unlock()
			for _, bad := range []struct {
				query  string
				status int
				reads  int
			}{
				{"interface=em0&start=bad&end=bad", 400, 0},
				{"interface=em0&start=2026-10-08T00:00:00.0Z&end=2026-10-08T00:00:30Z", 400, 0},
				{"interface=em0&interval=bad", 400, 0},
				{"interface=em0&start=2026-10-07T23:59:59Z&end=2026-10-08T00:00:30Z", 400, 1},
				{"interface=em0&interval=" + strings.Repeat("f", 32) + ".1", 404, 1},
				{"interface=em0&start=2026-10-08T00:00:05Z&end=2026-10-08T00:00:30Z&interval=" + strings.Split(generation(v), ".")[0] + ".1", 404, 1},
			} {
				mu.RLock()
				before := calls
				mu.RUnlock()
				result, err := b.get(s.ctx, "/traffic?"+bad.query)
				mu.RLock()
				reads := calls - before
				mu.RUnlock()
				if err != nil || result.status != bad.status || reads != bad.reads || strings.Contains(string(result.body), `aria-label="Traffic history data"`) || strings.Contains(string(result.body), "<svg") {
					return errContract
				}
			}
		}

	}
	// Additive/hostile text must remain escaped and must suppress estimates.
	v, _ := decode(examples["zero-delta"])
	h := obj(v["history"])
	h["interface"] = "<script>fixture</script>"
	points := h["samples"].([]any)
	obj(points[1])["continuity"] = "<script>unknown</script>"
	data, _ := json.Marshal(v)
	mu.Lock()
	payload = data
	pinned = ""
	mu.Unlock()
	r, e := b.get(s.ctx, historyBrowserPath(text(h["interface"]), generation(v)))
	if e != nil || r.status != 200 || !historyHTML(r.body, v) || strings.Contains(string(r.body), "<script>") {
		return errContract
	}
	// A corrupted known continuous difference must never become a chart/table.
	v, _ = decode(examples["exact-totals-and-delta"])
	points = obj(v["history"])["samples"].([]any)
	obj(obj(points[1])["delta"])["received_bytes"] = "0"
	data, _ = json.Marshal(v)
	mu.Lock()
	payload = data
	mu.Unlock()
	r, e = b.get(s.ctx, historyBrowserPath("em0", generation(v)))
	if e != nil || r.status != 502 || strings.Contains(string(r.body), "<svg") || strings.Contains(string(r.body), `aria-label="Traffic history data"`) {
		return errContract
	}
	return nil
}
func (s *suite) historyExpiry(a, b *client, coreDir, name, selected string) bool {
	v, e := api(a, s.ctx, historyPath(name, selected), 410)
	if e != nil || !apiFailure(v, "generation_expired") {
		return false
	}
	fromCLI, e := s.cli(coreDir, strings.TrimPrefix(a.base, "http://"), false, "--interface", name, "--generation", selected, "history")
	if e != nil || !apiFailure(fromCLI, "generation_expired") {
		return false
	}
	path := historyBrowserPath(name, selected)
	full, e := b.get(s.ctx, path)
	if e != nil || !expiredHistory(full) {
		return false
	}
	part, e := b.fragment(s.ctx, path)
	return e == nil && workspaceFragment(part) && expiredHistory(part)
}

func expiredHistory(r response) bool {
	body := string(r.body)
	return r.status == 410 && htmlGeneration(r.body) == "" && safeHTMLScripts(r.body) &&
		strings.Contains(body, "generation_expired") && !strings.Contains(body, "<svg") &&
		!strings.Contains(body, `id="traffic-sources"`) && !strings.Contains(body, `id="traffic-chart-data"`)
}
