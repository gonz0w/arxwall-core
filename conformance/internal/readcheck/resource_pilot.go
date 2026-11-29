// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const resourcePilotKind = "independent-pf-reaped-child-resource-pilot-not-small-stress-hardware-or-full-m1-acceptance"
const resourceReaders, resourceRequests = 10, 20
const resourceIdle = 5 * time.Minute

var resourcePilotChecks = []string{
	"resource-pilot-ten-reader-full-and-fragment-cached-pages",
	"resource-pilot-owned-warm-rss-and-five-minute-process-and-reaped-child-cpu",
	"resource-pilot-periodic-collection-and-native-public-recovery",
}

type ResourceLatencyEvidence struct {
	Kind      string  `json:"kind"`
	Samples   int     `json:"samples"`
	Minimum   int64   `json:"minimum_ns"`
	P50       int64   `json:"p50_ns"`
	P95       int64   `json:"p95_ns"`
	Maximum   int64   `json:"maximum_ns"`
	Elapsed   int64   `json:"elapsed_ns"`
	Durations []int64 `json:"durations_ns"`
}
type ResourceRoleEvidence struct {
	Role              string `json:"role"`
	RSS               uint64 `json:"warm_rss_bytes"`
	User              uint64 `json:"user_cpu_us"`
	System            uint64 `json:"system_cpu_us"`
	CPU               uint64 `json:"cpu_us"`
	LowerUS           uint64 `json:"elapsed_lower_us"`
	UpperUS           uint64 `json:"elapsed_upper_us"`
	LowerPPM          uint64 `json:"cpu_lower_ppm"`
	UpperPPM          uint64 `json:"cpu_upper_ppm"`
	Child             uint64 `json:"reaped_child_cpu_us"`
	Accounted         uint64 `json:"accounted_cpu_us"`
	AccountedLowerPPM uint64 `json:"accounted_cpu_lower_ppm"`
	AccountedUpperPPM uint64 `json:"accounted_cpu_upper_ppm"`
}
type ResourcePilotEvidence struct {
	Scope             string                    `json:"scope"`
	Readers           int                       `json:"readers"`
	Requests          int                       `json:"requests_per_reader_per_kind"`
	Warmup            int                       `json:"warmups_per_reader_per_kind"`
	Interfaces        int                       `json:"interfaces"`
	Addresses         int                       `json:"addresses"`
	IPv4Routes        int                       `json:"ipv4_routes"`
	IPv6Routes        int                       `json:"ipv6_routes"`
	Pages             []ResourceLatencyEvidence `json:"pages"`
	Roles             []ResourceRoleEvidence    `json:"roles"`
	RSS               uint64                    `json:"combined_warm_rss_bytes"`
	LowerPPM          uint64                    `json:"combined_cpu_lower_ppm"`
	UpperPPM          uint64                    `json:"combined_cpu_upper_ppm"`
	AccountedLowerPPM uint64                    `json:"combined_accounted_cpu_lower_ppm"`
	AccountedUpperPPM uint64                    `json:"combined_accounted_cpu_upper_ppm"`
	Generations       uint64                    `json:"periodic_generation_advance"`
}
type timedResource struct {
	sample        resourceSample
	before, after time.Time
}

func (s *suite) timedResource(pid int) (timedResource, bool) {
	before := time.Now()
	data, ok := command(s.ctx, resourceOracle, "children", strconv.Itoa(pid))
	after := time.Now()
	sample, valid := childResourceFrame(data)
	return timedResource{sample, before, after}, ok && valid && after.After(before)
}

// Every accounting instant lies inside its own command bracket. The lower
// elapsed denominator gives the conservative CPU upper bound. Private process
// birth identity and absolute times never leave the controller.
func resourceInterval(role string, a, b timedResource, identity uint64) (ResourceRoleEvidence, bool) {
	low := b.before.Sub(a.after).Microseconds()
	high := b.after.Sub(a.before).Microseconds() + 1 // outward rounding
	if low < resourceIdle.Microseconds() || high > (6*time.Minute).Microseconds() ||
		a.after.Before(a.before) || b.after.Before(b.before) || high < low || !resourcePair(a.sample, b.sample, identity) {
		return ResourceRoleEvidence{}, false
	}
	cpu := b.sample.cpu - a.sample.cpu
	child := b.sample.child - a.sample.child
	// Meter ranges and the interval bounds keep both integer products in uint64.
	if cpu > 3600000000 || child > 3600000000 || cpu+child > 3600000000 {
		return ResourceRoleEvidence{}, false
	}
	return ResourceRoleEvidence{role, a.sample.rss, b.sample.user - a.sample.user, b.sample.system - a.sample.system,
		cpu, uint64(low), uint64(high), cpu * 1000000 / uint64(high), (cpu*1000000 + uint64(low) - 1) / uint64(low),
		child, cpu + child, (cpu + child) * 1000000 / uint64(high), ((cpu+child)*1000000 + uint64(low) - 1) / uint64(low)}, true
}

func resourceLatency(kind string, samples []time.Duration, elapsed time.Duration) (ResourceLatencyEvidence, bool) {
	if (kind != "full" && kind != "fragment") || len(samples) != resourceReaders*resourceRequests || elapsed <= 0 {
		return ResourceLatencyEvidence{}, false
	}
	values := append([]time.Duration(nil), samples...)
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	if values[0] <= 0 || values[len(values)-1] > elapsed {
		return ResourceLatencyEvidence{}, false
	}
	// Nearest rank over every completed request; no dropped errors, trimming,
	// averaging reader percentiles, interpolation or fabricated zero durations.
	durations := make([]int64, len(samples))
	for i, d := range samples {
		durations[i] = int64(d)
	}
	return ResourceLatencyEvidence{kind, len(values), int64(values[0]), int64(values[(50*len(values)+99)/100-1]), int64(values[(95*len(values)+99)/100-1]), int64(values[len(values)-1]), int64(elapsed), durations}, true
}

func resourceCohort(ctx context.Context, clients []*client, selected object, fragment bool) (ResourceLatencyEvidence, bool) {
	if len(clients) != resourceReaders {
		return ResourceLatencyEvidence{}, false
	}
	path := "/access?generation=" + url.QueryEscape(generation(selected))
	kind := "full"
	if fragment {
		kind = "fragment"
	}
	request := func(c *client) (time.Duration, bool) {
		start := time.Now()
		var r response
		var e error
		if fragment {
			r, e = c.fragment(ctx, path)
		} else {
			r, e = c.get(ctx, path)
		}
		end := time.Now()
		return end.Sub(start), e == nil && pfPageDuring(r, selected, start, end, fragment)
	}
	// Login and one complete warmup per reader/kind are outside the distribution.
	for _, c := range clients {
		if _, ok := request(c); !ok {
			return ResourceLatencyEvidence{}, false
		}
	}
	release := make(chan struct{})
	type result struct {
		samples []time.Duration
		ok      bool
	}
	results := make(chan result, len(clients))
	var ready sync.WaitGroup
	ready.Add(len(clients))
	for _, c := range clients {
		go func(c *client) {
			ready.Done()
			<-release
			values := make([]time.Duration, 0, resourceRequests)
			for range resourceRequests {
				d, ok := request(c)
				if !ok {
					results <- result{ok: false}
					return
				}
				values = append(values, d)
			}
			results <- result{values, true}
		}(c)
	}
	ready.Wait()
	start := time.Now()
	close(release)
	all := make([]time.Duration, 0, resourceReaders*resourceRequests)
	valid := true
	for range clients {
		r := <-results
		valid = valid && r.ok
		all = append(all, r.samples...)
	}
	elapsed := time.Since(start)
	if !valid {
		return ResourceLatencyEvidence{}, false
	}
	return resourceLatency(kind, all, elapsed)
}

func resourceGenerationAdvance(before, after string) (uint64, bool) {
	a, b := strings.Split(before, "."), strings.Split(after, ".")
	if len(a) != 2 || len(b) != 2 || a[0] != b[0] || len(a[0]) != 32 {
		return 0, false
	}
	x, e := strconv.ParseUint(a[1], 10, 64)
	y, f := strconv.ParseUint(b[1], 10, 64)
	return y - x, e == nil && f == nil && y >= x && y-x >= 20 && strconv.FormatUint(x, 10) == a[1] && strconv.FormatUint(y, 10) == b[1]
}

func (s *suite) resourcePilot(a, b *client, dir, consoleToken string, core, console *service, helper *pfHelper) bool {
	evidence := &ResourcePilotEvidence{Scope: "qemu-tcg-smoke-not-declared-small-or-stress", Readers: resourceReaders, Requests: resourceRequests, Warmup: 1}
	selected, e := s.pfStable(a, b, dir, "")
	if e != nil {
		return false
	}
	// Export counts only; no interface names, addresses, route rows or generation ID.
	id := generation(selected)
	interfaces, e := api(a, s.ctx, "/api/v1/observations/current/interfaces?limit=500&generation="+url.QueryEscape(id), 200)
	if e != nil {
		return false
	}
	rows, next, e := page(interfaces, "interfaces", id)
	if e != nil || next != "" || obj(interfaces["section"])["state"] != "ready" {
		return false
	}
	evidence.Interfaces = len(rows)
	for _, row := range rows {
		addresses, ok := row["addresses"].([]any)
		if !ok {
			return false
		}
		evidence.Addresses += len(addresses)
	}
	var valid bool
	evidence.IPv4Routes, valid = integer(obj(selected["ipv4_routes"])["count"], 4096)
	if !valid {
		return false
	}
	evidence.IPv6Routes, valid = integer(obj(selected["ipv6_routes"])["count"], 4096)
	if !valid {
		return false
	}
	// Reuse the original independent session and add nine; no extra burst
	// beyond the Console's existing ten-login admission capacity is needed.
	clients := []*client{b}
	for range resourceReaders - 1 {
		c := newClient(strings.TrimPrefix(b.base, "http://"), "", true)
		c.secrets = b.secrets
		if _, e := s.login(c, consoleToken); e != nil {
			return false
		}
		clients = append(clients, c)
	}
	s.stage = resourcePilotChecks[0]
	for _, fragment := range []bool{false, true} {
		s.stage = resourcePilotChecks[0] + "/full"
		if fragment {
			s.stage = resourcePilotChecks[0] + "/fragment"
		}
		result, ok := resourceCohort(s.ctx, clients, selected, fragment)
		if !ok {
			return false
		}
		evidence.Pages = append(evidence.Pages, result)
	}
	s.stage = resourcePilotChecks[0]
	s.pass(s.stage)
	s.stage = resourcePilotChecks[1]
	owned := []struct {
		role     string
		pid      int
		identity uint64
	}{{"core", core.cmd.Process.Pid, 32767}, {"console", console.cmd.Process.Pid, 32767}, {"pf-helper", helper.cmd.Process.Pid, 32766}}
	// Reads before/after the interval prove the same Core kept publishing; there
	// are no controller HTTP requests, refreshes or process scans during the wait.
	current, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(current) {
		return false
	}
	before := make([]timedResource, 0, len(owned))
	for _, role := range owned {
		sample, ok := s.timedResource(role.pid)
		if !ok {
			return false
		}
		before = append(before, sample)
	}
	if waitHistoryPause(s.ctx, resourceIdle) != nil {
		return false
	}
	after := make([]timedResource, 0, len(owned))
	for _, role := range owned {
		sample, ok := s.timedResource(role.pid)
		if !ok {
			return false
		}
		after = append(after, sample)
	}
	for i, role := range owned {
		r, ok := resourceInterval(role.role, before[i], after[i], role.identity)
		if !ok {
			return false
		}
		evidence.Roles = append(evidence.Roles, r)
		evidence.RSS += r.RSS
		evidence.LowerPPM += r.LowerPPM
		evidence.UpperPPM += r.UpperPPM
		evidence.AccountedLowerPPM += r.AccountedLowerPPM
		evidence.AccountedUpperPPM += r.AccountedUpperPPM
	}
	s.pass(s.stage)
	s.stage = resourcePilotChecks[2]
	latest, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(latest) {
		return false
	}
	evidence.Generations, valid = resourceGenerationAdvance(generation(current), generation(latest))
	if !valid {
		return false
	}
	if _, e = s.pfStable(a, b, dir, generation(latest)); e != nil {
		return false
	}
	s.pass(s.stage)
	s.report.ResourcePilot = evidence
	return true
}
