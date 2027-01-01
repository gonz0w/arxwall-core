// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

const pressureProfile = "openbsd-" + pressureRelease + "-amd64"

type Config struct {
	Core, Console, Control string
	Disposable, Native     bool
}
type Report struct {
	Mixed                 *MixedEvidence          `json:"pf_mixed,omitempty"`
	ResourcePilot         *ResourcePilotEvidence  `json:"resource_pilot,omitempty"`
	RulePressure          *RulePressureEvidence   `json:"rule_active_request_cohort,omitempty"`
	RuleAdmissionFailures []RuleAdmissionEvidence `json:"rule_admission_failures,omitempty"`
	RulePeerDenials       []RulePeerEvidence      `json:"rule_peer_denials,omitempty"`
	Version               int                     `json:"version"`
	Kind                  string                  `json:"kind"`
	Profile               string                  `json:"profile"`
	Passed                []string                `json:"passed"`
	ServiceCounts         []ServiceCountEvidence  `json:"service_counts,omitempty"`
	RouteCounts           []RouteCountEvidence    `json:"route_counts,omitempty"`
	CounterRows           int                     `json:"counter_rows,omitempty"`
}
type suite struct {
	ctx    context.Context
	config Config
	report Report
	stage  string
	user   *syscall.Credential
}

func (s *suite) pass(stage string) { s.report.Passed = append(s.report.Passed, stage) }
func (s *suite) fail() error       { return errors.New("conformance assertion failed: " + s.stage) }
func token(directory, name string) (string, error) {
	p := filepath.Join(directory, name)
	f, e := os.Lstat(p)
	if e != nil || !f.Mode().IsRegular() || f.Mode().Perm() != 0600 || f.Size() != 44 {
		return "", errContract
	}
	b, e := os.ReadFile(p)
	if e != nil || len(b) != 44 || b[43] != '\n' {
		return "", errContract
	}
	v := string(b[:43])
	raw, e := base64.RawURLEncoding.Strict().DecodeString(v)
	if e != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != v {
		return "", errContract
	}
	return v, nil
}
func (s *suite) cli(directory, endpoint string, success bool, args ...string) (object, error) {
	a := append([]string{"--state-dir", directory, "--endpoint", endpoint}, args...)
	data, ok := commandAs(s.ctx, s.user, s.config.Control, a...)
	if ok != success {
		return nil, errContract
	}
	return decode(data)
}
func (s *suite) wait(c *client) (object, error) {
	until := time.Now().Add(90 * time.Second)
	for time.Now().Before(until) {
		v, e := api(c, s.ctx, "/api/v1/status", 200)
		if e != nil {
			return nil, e
		}
		pending, ok := v["pending"].(bool)
		if !ok {
			return nil, errContract
		}
		if !pending {
			v, e = api(c, s.ctx, "/api/v1/observations/current", 200)
			if e != nil || !summary(v) {
				return nil, errContract
			}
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
func (s *suite) login(c *client, secret string) ([]byte, error) {
	r, e := c.get(s.ctx, "/login")
	if e != nil || r.status != 200 || csrf(r.body) == "" {
		return nil, errContract
	}
	challenge := csrf(r.body)
	for _, path := range []string{"/favicon.ico", "/missing-resource"} {
		v, e := c.get(s.ctx, path)
		if e != nil || v.status != 404 || len(v.cookies) != 0 {
			return nil, errContract
		}
	}
	r, e = c.form(s.ctx, "/login", url.Values{"csrf": {challenge}, "token": {secret}})
	if e != nil || r.status != 303 || r.header.Get("Location") != "/" {
		return nil, errContract
	}
	sessions := 0
	for _, cookie := range r.cookies {
		if cookie.Name == "arxwall_session" {
			sessions++
			if cookie.Value == "" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
				return nil, errContract
			}
			c.secrets = append(c.secrets, cookie.Value)
		}
	}
	if sessions != 1 {
		return nil, errContract
	}
	r, e = c.get(s.ctx, "/")
	if e != nil || r.status != 200 || csrf(r.body) == "" || !validGeneration(htmlGeneration(r.body)) {
		return nil, errContract
	}
	return r.body, nil
}
func (s *suite) nativeFacts(v object, rows []object) bool {
	if !s.config.Native {
		return true
	}
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" {
		return false
	}
	release, ok := command(s.ctx, "/sbin/sysctl", "-n", "kern.osrelease")
	if !ok || strings.TrimSpace(string(release)) != pressureRelease {
		return false
	}
	for _, key := range []string{"os", "interfaces", "counters", "ipv4_routes", "ipv6_routes"} {
		x := obj(v[key])
		if x["state"] != "ready" || x["latest_status"] != "ready" {
			return false
		}
	}
	facts := obj(obj(v["os"])["facts"])
	if facts["name"] != "OpenBSD" || facts["release"] != pressureRelease || facts["architecture"] != "amd64" {
		return false
	}
	interfaces, e := net.Interfaces()
	if e != nil {
		return false
	}
	native := []string{}
	actual := []string{}
	for _, item := range interfaces {
		native = append(native, fmt.Sprintf("%s/%d", item.Name, item.Index))
	}
	for _, item := range rows {
		n, ok := integer(item["index"], 1<<31-1)
		if !ok {
			return false
		}
		actual = append(actual, fmt.Sprintf("%s/%d", text(item["name"]), n))
	}
	sort.Strings(native)
	sort.Strings(actual)
	return reflect.DeepEqual(native, actual)
}

// Run launches only explicitly named disposable binaries. HTTP/CLI assertions
// use independently decoded public responses; no product package is imported.
func Run(ctx context.Context, config Config) (report Report, err error) {
	if !config.Disposable || os.Getuid() == 0 || os.Geteuid() == 0 || !executable(config.Core) || !executable(config.Control) || !executable(config.Console) || config.Native && (runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64") {
		return report, errors.New("explicit unprivileged disposable candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, config: config, report: Report{Version: 1, Kind: "independent-read-composition-not-full-m1-acceptance", Profile: "portable"}}
	if config.Native {
		s.report.Profile = pressureProfile
	}
	directory, e := os.MkdirTemp("", "arxwall-conformance-")
	if e != nil {
		return report, errContract
	}
	defer os.RemoveAll(directory)
	coreDir, consoleDir := filepath.Join(directory, "core"), filepath.Join(directory, "console")
	if os.Mkdir(coreDir, 0700) != nil || os.Mkdir(consoleDir, 0700) != nil {
		return report, errContract
	}
	s.stage = "explicit-bootstrap"
	for _, pair := range [][2]string{{config.Core, coreDir}, {config.Console, consoleDir}} {
		if _, ok := command(ctx, pair[0], "init", "--state-dir", pair[1]); !ok {
			return report, s.fail()
		}
		if _, ok := command(ctx, pair[0], "init", "--state-dir", pair[1]); ok {
			return report, s.fail()
		}
	}
	coreToken, e := token(coreDir, "management.token")
	if e != nil {
		return report, s.fail()
	}
	consoleToken, e := token(consoleDir, "console.token")
	if e != nil || consoleToken == coreToken {
		return report, s.fail()
	}
	core, e := start(ctx, config.Core, "Development API listening on ", "serve", "--development", "--state-dir", coreDir, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if core != nil && core.stop() != nil && err == nil {
			err = errors.New("Core cleanup failed")
			report = Report{}
		}
	}()
	a := newClient(core.endpoint, coreToken, false)
	a.secrets = append(a.secrets, consoleToken)
	v, e := s.wait(a)
	if e != nil {
		return report, s.fail()
	}
	selected := generation(v)
	console, e := start(ctx, config.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", core.endpoint, "--listen", "127.0.0.1:0")
	if e != nil {
		return report, s.fail()
	}
	defer func() {
		if console != nil && console.stop() != nil && err == nil {
			err = errors.New("Console cleanup failed")
			report = Report{}
		}
	}()
	b := newClient(console.endpoint, "", true)
	b.secrets = []string{coreToken, consoleToken}
	s.pass(s.stage)

	s.stage = "backend-authority-and-authentication"
	unauthenticated := newClient(core.endpoint, "", false)
	if r, e := unauthenticated.get(ctx, "/api/v1/status"); e != nil || r.status != 401 {
		return report, s.fail()
	}
	for _, h := range []http.Header{{"Authorization": {"Bearer invalid"}}, {"Authorization": {"Bearer " + consoleToken}}, {"Authorization": {"Bearer " + coreToken, "Bearer " + coreToken}}} {
		r, e := a.request(ctx, "GET", "/api/v1/status", "", h)
		if e != nil || r.status != 401 {
			return report, s.fail()
		}
	}
	for _, h := range []http.Header{{"Origin": {"null"}}, {"Sec-Fetch-Site": {"same-origin"}}, {"Host": {"invalid.example"}}} {
		r, e := a.request(ctx, "GET", "/api/v1/status", "", h)
		if e != nil || r.status != 403 {
			return report, s.fail()
		}
	}
	s.pass(s.stage)

	s.stage = "public-pages-and-cli"
	cliSummary, e := s.cli(coreDir, core.endpoint, true, "--generation", selected, "current")
	if e != nil || !summary(cliSummary) || generation(cliSummary) != selected || !reflect.DeepEqual(obj(v["os"])["facts"], obj(cliSummary["os"])["facts"]) {
		return report, s.fail()
	}
	allInterfaces := []object{}
	for _, resource := range []string{"interfaces", "counters", "routes"} {
		query := url.Values{"generation": {selected}, "limit": {"1"}}
		expectedOffset, total := 0, -1
		seen := map[string]bool{}
		for pages := 0; ; pages++ {
			if pages >= 8193 {
				return report, s.fail()
			}
			path := "/api/v1/observations/current/" + resource + "?" + query.Encode()
			d, e := api(a, ctx, path, 200)
			if e != nil {
				return report, s.fail()
			}
			rows, next, e := page(d, resource, selected)
			if e != nil {
				return report, s.fail()
			}
			p := obj(d["page"])
			offset, _ := integer(p["offset"], 8192)
			if offset != expectedOffset {
				return report, s.fail()
			}
			if p["total"] != nil {
				n, _ := integer(p["total"], 8192)
				if total >= 0 && total != n {
					return report, s.fail()
				}
				total = n
			}
			selectors := []string{"--generation", selected, "--limit", "1", resource}
			if query.Get("cursor") != "" {
				selectors = []string{"--cursor", query.Get("cursor"), resource}
			}
			fromCLI, e := s.cli(coreDir, core.endpoint, true, selectors...)
			if e != nil || generation(fromCLI) != selected || !reflect.DeepEqual(d["page"], fromCLI["page"]) {
				return report, s.fail()
			}
			if resource == "interfaces" {
				allInterfaces = append(allInterfaces, rows...)
			}
			expectedOffset += len(rows)
			if next == "" {
				if total >= 0 && expectedOffset != total {
					return report, s.fail()
				}
				break
			}
			if len(rows) == 0 || seen[next] {
				return report, s.fail()
			}
			seen[next] = true
			query = url.Values{"cursor": {next}}
		}
	}
	s.pass(s.stage)
	s.stage = "independent-native-os-and-interface-facts"
	if !s.nativeFacts(v, allInterfaces) {
		return report, s.fail()
	}
	if config.Native {
		s.pass(s.stage)
	}

	s.stage = "browser-login-and-selected-facts"
	r, e := b.get(ctx, "/")
	if e != nil || r.status != 303 || r.header.Get("Location") != "/login" {
		return report, s.fail()
	}
	r, e = b.get(ctx, "/login")
	if e != nil || r.status != 200 || csrf(r.body) == "" {
		return report, s.fail()
	}
	r, e = b.form(ctx, "/login", url.Values{"csrf": {csrf(r.body)}, "token": {coreToken}})
	if e != nil || r.status != 401 {
		return report, s.fail()
	}
	home, e := s.login(b, consoleToken)
	if e != nil {
		return report, s.fail()
	}
	selected = htmlGeneration(home)
	for _, item := range [][2]string{{"interfaces", "/networks"}, {"counters", "/traffic"}, {"routes", "/networks/routes"}} {
		query := "?generation=" + url.QueryEscape(selected) + "&limit=1"
		d, e := api(a, ctx, "/api/v1/observations/current/"+item[0]+query, 200)
		if e != nil {
			return report, s.fail()
		}
		rows, _, e := page(d, item[0], selected)
		if e != nil {
			return report, s.fail()
		}
		r, e = b.get(ctx, item[1]+query)
		if e != nil || r.status != 200 || htmlGeneration(r.body) != selected || !htmlFacts(r.body, rows, item[0]) {
			return report, s.fail()
		}
		if strings.Contains(string(r.body), localEnhancement) {
			part, err := b.fragment(ctx, item[1]+query)
			if err != nil || part.status != 200 || !workspaceFragment(part) || htmlGeneration(part.body) != selected || !htmlFacts(part.body, rows, item[0]) {
				return report, s.fail()
			}
		}
	}
	for _, path := range []string{"/system", "/access", "/vpn"} {
		r, e = b.get(ctx, path)
		if e != nil || r.status != 200 || !strings.Contains(string(r.body), "Read-only development") {
			return report, s.fail()
		}
	}
	pf, e := api(a, ctx, "/api/v1/observations/current/pf", 501)
	if e != nil || obj(pf["error"])["code"] != "not_implemented" {
		return report, s.fail()
	}
	s.pass(s.stage)

	if config.Native {
		s.stage = "independent-native-route-api-cli-console-and-pages"
		if s.nativeRoutes(a, b, coreDir) != nil {
			return report, s.fail()
		}
		s.pass(s.stage)
	}

	if config.Native {
		s.stage = "independent-native-counter-api-cli-console-and-pages"
		if s.nativeCounters(a, b, coreDir) != nil {
			return report, s.fail()
		}
		s.pass(s.stage)
	}

	s.stage = "history-selector-boundary"
	if !s.historySelectors(a, b, selected) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "history-public-api-cli-and-cache"
	historyInterface, e := s.historyPublic(a, b, coreDir)
	if e != nil {
		return report, s.fail()
	}
	s.stage = "history-synthetic-console-chart-and-table"
	if e = s.syntheticHistory(); e != nil {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.pass("history-window-summary-and-selection")

	s.stage = "pf-synthetic-console-facts-and-freshness"
	if s.syntheticPF() != nil {
		return report, s.fail()
	}
	s.pass(s.stage)

	s.stage = "rules-synthetic-console-pages-and-freshness"
	if s.syntheticRules() != nil {
		return report, s.fail()
	}
	s.stage = "rules-synthetic-console-pages-and-freshness"
	s.pass(s.stage)

	s.stage = "csrf-origin-refresh-and-logout"
	r, e = b.request(ctx, "GET", "/", "", http.Header{"Host": {"invalid.example"}})
	if e != nil || r.status != 403 {
		return report, s.fail()
	}
	r, e = b.form(ctx, "/refresh", url.Values{"csrf": {"invalid"}, "return": {"/"}})
	if e != nil || r.status != 403 {
		return report, s.fail()
	}
	r, e = b.request(ctx, "POST", "/refresh", "csrf=invalid&return=%2F", http.Header{"Origin": {"http://invalid.example"}, "Content-Type": {"application/x-www-form-urlencoded"}})
	if e != nil || r.status != 403 {
		return report, s.fail()
	}
	r, e = b.form(ctx, "/refresh", url.Values{"csrf": {csrf(home)}, "return": {"/"}})
	if e != nil || r.status != 303 || r.header.Get("Location") != "/" {
		return report, s.fail()
	}
	r, e = b.get(ctx, "/")
	if e != nil || r.status != 200 || !strings.Contains(string(r.body), "Collection requested") {
		return report, s.fail()
	}
	r, e = b.form(ctx, "/logout", url.Values{"csrf": {csrf(r.body)}})
	if e != nil || r.status != 303 || r.header.Get("Location") != "/login" {
		return report, s.fail()
	}
	r, e = b.get(ctx, "/")
	if e != nil || r.status != 303 {
		return report, s.fail()
	}
	s.pass(s.stage)

	s.stage = "console-restart-invalidates-session"
	if _, e = s.login(b, consoleToken); e != nil {
		return report, s.fail()
	}
	consoleAddress := console.endpoint
	if console.stop() != nil {
		return report, s.fail()
	}
	console = nil
	console, e = start(ctx, config.Console, "Development Console listening on ", "serve", "--development", "--state-dir", consoleDir, "--core-state-dir", coreDir, "--core-endpoint", core.endpoint, "--listen", consoleAddress)
	if e != nil {
		return report, s.fail()
	}
	r, e = b.get(ctx, "/")
	if e != nil || r.status != 303 || r.header.Get("Location") != "/login" {
		return report, s.fail()
	}
	home, e = s.login(b, consoleToken)
	if e != nil {
		return report, s.fail()
	}
	selected = htmlGeneration(home)
	s.pass(s.stage)

	s.stage = "core-outage-shutdown"
	coreAddress := core.endpoint
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	s.stage = "core-outage-visible-error"
	r, e = b.get(ctx, "/")
	if e != nil || r.status != 502 || !strings.Contains(string(r.body), "connection_unavailable") {
		return report, s.fail()
	}
	s.stage = "core-restart-observation"
	core, e = start(ctx, config.Core, "Development API listening on ", "serve", "--development", "--state-dir", coreDir, "--listen", coreAddress)
	if e != nil {
		return report, s.fail()
	}
	v, e = s.wait(a)
	if e != nil || generation(v) == selected {
		return report, s.fail()
	}
	s.stage = "core-restart-api-expiry"
	expired, e := api(a, ctx, "/api/v1/observations/current?generation="+url.QueryEscape(selected), 410)
	if e != nil || obj(expired["error"])["code"] != "generation_expired" {
		return report, s.fail()
	}
	s.stage = "core-restart-html-expiry"
	r, e = b.get(ctx, "/?generation="+url.QueryEscape(selected))
	if e != nil || r.status != 410 || !strings.Contains(string(r.body), "generation_expired") || htmlGeneration(r.body) != "" {
		return report, s.fail()
	}
	s.stage = "core-restart-html-recovery"
	r, e = b.get(ctx, "/?generation="+url.QueryEscape(generation(v)))
	if e != nil || r.status != 200 || htmlGeneration(r.body) != generation(v) {
		return report, s.fail()
	}
	s.pass("core-outage-restart-and-expiry")
	s.stage = "history-restart-expiry"
	if !s.historyExpiry(a, b, coreDir, historyInterface, selected) {
		return report, s.fail()
	}
	s.pass(s.stage)

	s.stage = "owned-process-and-listener-shutdown"
	if console.stop() != nil {
		return report, s.fail()
	}
	console = nil
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	s.pass(s.stage)
	return s.report, nil
}
