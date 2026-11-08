// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const serviceJail = "/arxwall-service-jail"
const serviceFixture = "/home/arxwall-conformance/service-fixture"

type ServiceConfig struct {
	Core, Control string
	Disposable    bool
}

func (s *suite) serviceWait(a *client, old, state, status string) (object, error) {
	until := time.Now().Add(60 * time.Second)
	for time.Now().Before(until) && s.ctx.Err() == nil {
		v, e := api(a, s.ctx, serviceResource, 200)
		if e == nil {
			_, ok := services(v, "")
			m := obj(v["observation"])
			sec := obj(v["section"])
			if ok && generation(v) != old && m["collecting"] == false && sec["state"] == state && sec["latest_status"] == status {
				return v, nil
			}
		}
		select {
		case <-s.ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	s.stage += "/no-matching-published-section"
	return nil, errContract
}
func (s *suite) serviceCompare(a *client, dir string, v object) bool {
	id := generation(v)
	p, e := api(a, s.ctx, serviceResource+"?generation="+url.QueryEscape(id), 200)
	c, e2 := s.cli(dir, strings.TrimPrefix(a.base, "http://"), true, "--generation", id, "services")
	return e == nil && e2 == nil && sameServices(p, v) && sameServices(c, v)
}
func (s *suite) serviceStable(a *client, old string) (object, error) {
	for retry := 0; retry < 4; retry++ {
		// Space requests before the lower bracket, preserving the public
		// six-token/0.6-per-second limiter without retrying a failed request.
		if waitHistoryPause(s.ctx, 1800*time.Millisecond) != nil {
			return nil, errContract
		}
		data, ok := commandAs(s.ctx, pfUser, serviceFixture, "counts")
		before, valid := serviceOracle(data)
		if !ok || !valid || before[6] != (serviceCounts{4, 1, 1}) || before[10] != (serviceCounts{}) || !s.pfRefresh(a) {
			return nil, errContract
		}
		v, e := s.serviceWait(a, old, "ready", "ready")
		if e != nil {
			return nil, e
		}
		data, ok = commandAs(s.ctx, pfUser, serviceFixture, "counts")
		after, valid := serviceOracle(data)
		rows, vok := services(v, generation(v))
		if ok && valid && vok && reflect.DeepEqual(before, after) && reflect.DeepEqual(rows, before) {
			return v, nil
		}
		old = generation(v)
	}
	return nil, errContract
}
func fixtureMode(mode string) bool {
	if !serviceFixtureMode(mode) {
		return false
	}
	// Root-owned, literal, private-jail selector; this is never a product option.
	return os.WriteFile(serviceJail+"/fixture-mode", []byte(mode+"\n"), 0644) == nil
}
func (s *suite) serviceOriginalCLI(dir string, v object) bool {
	data, e := json.Marshal(v)
	if e != nil {
		return false
	}
	data = append(data, '\n')
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		token, e := token(dir, "management.token")
		if e != nil || r.Method != "GET" || r.URL.RequestURI() != serviceResource+"?generation="+generation(v) || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}))
	defer server.Close()
	out, ok := commandAs(s.ctx, pfUser, s.config.Control, "--state-dir", dir, "--endpoint", strings.TrimPrefix(server.URL, "http://"), "--generation", generation(v), "services")
	return ok && requests.Load() == 1 && bytes.Equal(out, data)
}

// RunServices is a root-owned disposable fixture controller. Product processes
// and the independent native count reader run with UID/GID 32767/no groups.
// Only private jail permissions and fixture ownership require root.
func RunServices(ctx context.Context, c ServiceConfig) (report Report, err error) {
	if !c.Disposable || runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || !executable(c.Core) || !executable(c.Control) || !executable(serviceFixture) {
		return report, errors.New("explicit root disposable service candidates required")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	s := &suite{ctx: ctx, user: pfUser, config: Config{Core: c.Core, Control: c.Control}, stage: "services-private-fixture-bootstrap", report: Report{Version: 1, Kind: serviceFailureKind, Profile: "openbsd-7.9-amd64"}}
	release, ok := command(ctx, "/sbin/sysctl", "-n", "kern.osrelease")
	if !ok || strings.TrimSpace(string(release)) != "7.9" {
		return report, s.fail()
	}
	s.stage = "services-private-fixture-init"
	dir := serviceJail + "/state"
	if _, ok := commandAs(ctx, pfUser, c.Core, "init", "--state-dir", dir); !ok {
		return report, s.fail()
	}
	defer os.Remove(filepath.Join(dir, "management.token"))
	s.stage = "services-private-fixture-credential"
	secret, e := token(dir, "management.token")
	if e != nil {
		return report, s.fail()
	}
	ps := serviceJail + "/bin/ps"
	defer func() { _ = os.Chmod(ps, 0555); _ = fixtureMode("native") }()
	if os.Chmod(ps, 0) != nil {
		return report, s.fail()
	}
	args := []string{"serve", "--development", "--state-dir", "/state", "--listen", "127.0.0.1:0"}
	s.stage = "services-private-fixture-launch"
	core, e := startInJail(ctx, pfUser, serviceJail, "/core", "Development API listening on ", args...)
	if e != nil {
		return report, errors.New("private service fixture launch failed: " + e.Error())
	}
	defer func() {
		if core != nil && core.stop() != nil {
			report = Report{}
			err = errors.New("service Core cleanup failed")
		}
	}()
	a := newClient(core.endpoint, secret, false)
	s.stage = "services-missing-denied-api-cli"
	missing, e := s.serviceWait(a, "", "missing", "permission-denied")
	if e != nil || !s.serviceCompare(a, dir, missing) {
		return report, s.fail()
	}
	s.pass("services-missing-denied-api-cli")
	s.stage = "services-native-counts-renamed-cross-uid-stopped-zombie-and-absence"
	if os.Chmod(ps, 0555) != nil || !fixtureMode("native") {
		return report, s.fail()
	}
	ready, e := s.serviceStable(a, generation(missing))
	if e != nil || !s.serviceCompare(a, dir, ready) {
		return report, s.fail()
	}
	counts, _ := services(ready, generation(ready))
	for i, n := range counts {
		s.report.ServiceCounts = append(s.report.ServiceCounts, ServiceCountEvidence{serviceNames[i], n})
	}
	s.pass(s.stage)
	s.stage = "services-auth-method-body-and-literal-selector-rejection"
	unauth := newClient(core.endpoint, "", false)
	v, e := api(unauth, ctx, serviceResource, 401)
	if e != nil || !apiFailure(v, "unauthorized") {
		return report, s.fail()
	}
	for _, q := range []string{"?limit=1", "?cursor=x", "?name=relayd", "?pid=1", "?probe=1", "?generation=", "?generation=bad", "?generation=" + generation(ready) + "&generation=" + generation(ready), "?%67eneration=" + generation(ready), "?generation=" + generation(ready) + "&"} {
		v, e := api(a, ctx, serviceResource+q, 400)
		if e != nil || !apiFailure(v, "invalid_query") {
			return report, s.fail()
		}
	}
	for _, tc := range []struct {
		method, body string
		code         int
	}{{"POST", "", 405}, {"GET", "x", 400}} {
		r, e := a.request(ctx, tc.method, serviceResource, tc.body, nil)
		if e != nil || r.status != tc.code {
			return report, s.fail()
		}
	}
	for _, flag := range []string{"--limit", "--cursor"} {
		_, ok := commandAs(ctx, pfUser, c.Control, "--state-dir", dir, "--endpoint", core.endpoint, flag, "1", "services")
		if ok {
			return report, s.fail()
		}
	}
	if !s.serviceCompare(a, dir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "services-cli-one-original-response"
	if !s.serviceOriginalCLI(dir, ready) {
		return report, s.fail()
	}
	s.pass(s.stage)
	previous := ready
	for _, tc := range serviceFailureCases {
		stage := "services-stale-" + tc.mode + "-retains-facts-and-pinned-generation"
		s.stage = stage + "/native-baseline-transition"
		// Select a fresh independently bracketed native predecessor immediately
		// before the transition. Freeze our owned idle Core across the mode
		// change so intervening normal periodic reads cannot replace its facts.
		baseline, e := s.serviceStable(a, generation(previous))
		if e != nil {
			return report, s.fail()
		}
		resume, e := s.pauseOwnedHistoryCore(core, 0)
		if resume != nil {
			defer resume()
		}
		if e != nil {
			return report, s.fail()
		}
		previous = baseline
		s.stage = stage + "/fixture-mode"
		if tc.mode == "denied" {
			if os.Chmod(ps, 0) != nil {
				return report, s.fail()
			}
		} else if !fixtureMode(tc.mode) {
			return report, s.fail()
		}
		s.stage = stage + "/resume-owned-core"
		if !s.historyNoChildren(core) || !resume() || !s.historyProcessState(core, false) {
			return report, s.fail()
		}
		s.stage = stage + "/paced-refresh"
		if waitHistoryPause(ctx, 1800*time.Millisecond) != nil || !s.pfRefresh(a) {
			return report, s.fail()
		}
		s.stage = stage + "/failed-publication"
		stale, e := s.serviceWait(a, generation(previous), "stale", tc.status)
		if e != nil {
			return report, s.fail()
		}
		if reason := serviceFailureReason(stale, previous, tc.status); reason != "" {
			s.stage += "/" + reason
			return report, s.fail()
		}
		s.stage = stage + "/pinned-api-cli"
		if !s.serviceCompare(a, dir, stale) || !s.serviceCompare(a, dir, previous) {
			return report, s.fail()
		}
		s.stage = stage + "/owned-direct-child-cleanup"
		if !s.faultChildCleanup(a, core, generation(stale)) {
			return report, s.fail()
		}
		// Recover after each vector so an eight-generation cache never forces
		// comparisons against an evicted original selection. Each next fault
		// has independently bracketed native facts, never a synthetic baseline.
		s.stage = stage + "/native-recovery"
		if os.Chmod(ps, 0555) != nil || !fixtureMode("native") {
			return report, s.fail()
		}
		recovered, e := s.serviceStable(a, generation(stale))
		if e != nil || !s.serviceCompare(a, dir, recovered) || !s.serviceCompare(a, dir, stale) {
			return report, s.fail()
		}
		previous = recovered
		s.stage = stage
		s.pass(stage)
	}
	s.stage = "services-recovery-keeps-prior-generations"
	if os.Chmod(ps, 0555) != nil || !fixtureMode("native") {
		return report, s.fail()
	}
	recovered, e := s.serviceStable(a, generation(previous))
	if e != nil || !s.serviceCompare(a, dir, recovered) || !s.serviceCompare(a, dir, previous) {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "services-retained-window-expiration-without-fallback"
	// Sequential refreshes spaced for the public six-token/0.6-per-second limiter.
	old := generation(recovered)
	current := old
	for i := 0; i < 9; i++ {
		select {
		case <-ctx.Done():
			return report, s.fail()
		case <-time.After(1800 * time.Millisecond):
		}
		if !s.pfRefresh(a) {
			return report, s.fail()
		}
		v, e := s.serviceWait(a, current, "ready", "ready")
		if e != nil {
			return report, s.fail()
		}
		current = generation(v)
	}
	expired, e := api(a, ctx, serviceResource+"?generation="+old, 410)
	cli, e2 := s.cli(dir, core.endpoint, false, "--generation", old, "services")
	if e != nil || e2 != nil || !apiFailure(expired, "generation_expired") || !apiFailure(cli, "generation_expired") {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "services-restart-expires-selection"
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	core, e = startInJail(ctx, pfUser, serviceJail, "/core", "Development API listening on ", args...)
	if e != nil {
		return report, s.fail()
	}
	a = newClient(core.endpoint, secret, false)
	v, e = s.serviceWait(a, "", "ready", "ready")
	if e != nil || generation(v) == current {
		return report, s.fail()
	}
	expired, e = api(a, ctx, serviceResource+"?generation="+current, 410)
	if e != nil || !apiFailure(expired, "generation_expired") {
		return report, s.fail()
	}
	s.pass(s.stage)
	s.stage = "services-owned-core-and-listener-shutdown"
	if core.stop() != nil {
		return report, s.fail()
	}
	core = nil
	s.pass(s.stage)
	return s.report, nil
}
