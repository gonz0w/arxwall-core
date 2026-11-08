// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const ntpdRequest = "/home/arxwall-ntpd-consumers/admission-request"

var ntpdAdmissionStages = []string{
	"ntpd-actual-rights-round-trip-and-fixed-requester-authority-preflight",
	"ntpd-wrong-peer-primary-and-supplementary-access-refusals",
	"ntpd-authorized-malformed-and-slow-request-closure",
	"ntpd-actually-sent-rights-interlock-and-explicit-reader-recovery",
	"ntpd-mixed-wrong-peers-pinned-reads-and-refresh-cohort",
}
var ntpdWrongProfiles = []string{"root", "wrong-uid-primary", "wrong-uid-supplementary", "wrong-gid"}
var ntpdMalformedModes = []string{"empty", "version", "operation", "reserved", "truncated", "extra", "duplicate", "no-eof", "slow-partial"}

type NTPDRightsEvidence struct {
	SentRights  int    `json:"sent_rights"`
	Disposition string `json:"disposition"`
	Reconciled  bool   `json:"reconciled"`
}
type NTPDCohortEvidence struct {
	WrongPeers      int  `json:"wrong_peers"`
	PinnedReads     int  `json:"pinned_reads"`
	RefreshRequests int  `json:"refresh_requests"`
	Scheduled       int  `json:"scheduled"`
	Coalesced       int  `json:"coalesced"`
	Throttled       int  `json:"throttled"`
	Bounded         bool `json:"bounded"`
}
type NTPDAdmissionEvidence struct {
	FixturePreflight   bool                 `json:"fixture_preflight"`
	SerialPeerRefusals int                  `json:"serial_peer_refusals"`
	MalformedRefusals  int                  `json:"malformed_refusals"`
	IdleDescriptors    int                  `json:"idle_descriptors"`
	Rights             []NTPDRightsEvidence `json:"rights"`
	Cohort             NTPDCohortEvidence   `json:"cohort"`
}

func ntpdCredential(profile string) *syscall.Credential {
	switch profile {
	case "allowed":
		return &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}
	case "root":
		return &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}}
	case "wrong-uid-primary":
		return &syscall.Credential{Uid: 65533, Gid: 65534, Groups: []uint32{}}
	case "wrong-uid-supplementary":
		return &syscall.Credential{Uid: 65533, Gid: 65533, Groups: []uint32{65534}}
	case "wrong-gid":
		return &syscall.Credential{Uid: 65534, Gid: 65533, Groups: []uint32{65534}}
	}
	return nil
}
func ntpdRefusal(data []byte, profile, mode string, rights int) bool {
	v, e := decode(data)
	if e != nil || len(v) != 12 || v["version"] != json.Number("1") || v["kind"] != "ntpd-admission-refusal" || v["profile"] != profile || v["mode"] != mode || v["connected"] != true || v["identity_checked"] != true || v["sent_rights"] != json.Number(strconv.Itoa(rights)) || v["bytes_received"] != json.Number("0") || v["closure"] != "eof" && v["closure"] != "reset" {
		return false
	}
	elapsed, ok := integer(v["elapsed_ms"], 2499)
	if !ok || elapsed < 0 {
		return false
	}
	sent, valid := integer(v["sent_bytes"], 16)
	early, typed := v["early_close"].(bool)
	if !valid || !typed {
		return false
	}
	if mode == "peer" {
		return sent == 8 && !early || early && (sent == 0 || sent == 8) && elapsed < 500
	}
	expected := map[string]int{"empty": 0, "version": 8, "operation": 8, "reserved": 8, "truncated": 7, "extra": 9, "duplicate": 16, "no-eof": 8, "slow-partial": 4, "rights-one": 8, "rights-125": 8}
	length, known := expected[mode]
	return known && !early && sent == length
}
func ntpdRequestRefusal(ctx context.Context, profile, mode string, rights int) bool {
	credential := ntpdCredential(profile)
	if credential == nil {
		return false
	}
	data, ok := commandAs(ctx, credential, ntpdRequest, profile, mode)
	return ok && ntpdRefusal(data, profile, mode, rights)
}
func ntpdPreflight(data []byte) bool {
	v, e := decode(data)
	return e == nil && len(v) == 5 && v["version"] == json.Number("1") && v["kind"] == "ntpd-admission-rights-preflight" && v["one_round_trip"] == true && v["rights_125_round_trip"] == true && v["rights_128_e2big"] == true
}
func (s *suite) ntpdAdmissionSnapshot(h *ntpdOwned) ([]string, error) {
	if h == nil {
		return nil, errContract
	}
	select {
	case <-h.done:
		return nil, errContract
	default:
	}
	pid := h.cmd.Process.Pid
	data, ok := command(s.ctx, ntpdKernel, strconv.Itoa(pid))
	v, e := decode(data)
	if !ok || e != nil || !ntpdProfile(v) || !ntpdCensus(s.ctx, 1, pid) {
		return nil, errContract
	}
	data, ok = command(s.ctx, "/bin/ps", "-A", "-o", "ppid=")
	if !ok || !historyCoreChildless(data, pid) {
		return nil, errContract
	}
	data, ok = command(s.ctx, "/usr/bin/fstat", "-n", "-p", strconv.Itoa(pid))
	slots, valid := rulePeerDescriptors(data, pid)
	after, e := os.Lstat(ntpdSocket)
	if !ok || !valid || e != nil || !ntpdEndpoint(after) || !os.SameFile(h.socket, after) || after.Mode() != h.socket.Mode() {
		return nil, errContract
	}
	return slots, nil
}

// Admission runs before Core starts: exact no-fact closures cannot be confused
// with a concurrent successful native collection. Rights refusal may fail-stop;
// only the actual owned process handle is reconciled/restarted.
func (s *suite) ntpdAdmission(h **ntpdOwned, evidence *NTPDAdmissionEvidence) error {
	s.stage = ntpdAdmissionStages[0]
	data, ok := commandAs(s.ctx, ntpdCredential("root"), ntpdRequest, "selftest")
	if !ok || !ntpdPreflight(data) {
		return s.fail()
	}
	for _, args := range [][]string{{}, {"unknown"}, {"allowed", "unknown"}, {"allowed", "peer"}, {"root", "version"}, {"allowed", "empty", "extra"}} {
		out, ok := commandAs(s.ctx, ntpdCredential("allowed"), ntpdRequest, args...)
		if ok || len(out) != 0 {
			return s.fail()
		}
	}
	evidence.FixturePreflight = true
	s.pass(s.stage)
	s.stage = ntpdAdmissionStages[1]
	baseline, e := s.ntpdAdmissionSnapshot(*h)
	if e != nil {
		return s.fail()
	}
	for _, profile := range ntpdWrongProfiles {
		for range 6 {
			if !ntpdRequestRefusal(s.ctx, profile, "peer", 0) {
				s.stage += "/" + profile
				return s.fail()
			}
			evidence.SerialPeerRefusals++
		}
		after, e := s.ntpdAdmissionSnapshot(*h)
		if e != nil || !reflect.DeepEqual(after, baseline) {
			return s.fail()
		}
	}
	s.pass(s.stage)
	s.stage = ntpdAdmissionStages[2]
	for _, mode := range ntpdMalformedModes {
		if !ntpdRequestRefusal(s.ctx, "allowed", mode, 0) {
			s.stage += "/" + mode
			return s.fail()
		}
		after, e := s.ntpdAdmissionSnapshot(*h)
		if e != nil || !reflect.DeepEqual(after, baseline) {
			s.stage += "/" + mode + "/profile-descriptors"
			return s.fail()
		}
		evidence.MalformedRefusals++
	}
	evidence.IdleDescriptors = 5
	s.pass(s.stage)
	s.stage = ntpdAdmissionStages[3]
	for _, tc := range []struct {
		mode   string
		rights int
	}{{"rights-one", 1}, {"rights-125", 125}} {
		if !ntpdRequestRefusal(s.ctx, "allowed", tc.mode, tc.rights) {
			s.stage += "/" + tc.mode + "/sender"
			return s.fail()
		}
		disposition := ""
		select {
		case <-(*h).done:
			if (*h).err == nil || !ntpdCensus(s.ctx, 0, 0) {
				return s.fail()
			}
			disposition = "fail-stop"
		case <-time.After(100 * time.Millisecond):
			after, e := s.ntpdAdmissionSnapshot(*h)
			if e != nil || !reflect.DeepEqual(after, baseline) {
				return s.fail()
			}
			disposition = "live-refusal"
		}
		// End a surviving refused reader explicitly; never claim a right was received.
		(*h).reap()
		if !ntpdCensus(s.ctx, 0, 0) {
			return s.fail()
		}
		out, ok := command(s.ctx, ntpdReader)
		if ok || len(out) != 0 || !ntpdCensus(s.ctx, 0, 0) || !ntpdReconcile((*h).socket) {
			return s.fail()
		}
		next, e := ntpdLaunch(s.ctx)
		if e != nil {
			return s.fail()
		}
		*h = next
		baseline, e = s.ntpdAdmissionSnapshot(next)
		if e != nil {
			return s.fail()
		}
		evidence.Rights = append(evidence.Rights, NTPDRightsEvidence{tc.rights, disposition, true})
	}
	s.pass(s.stage)
	return nil
}
func ntpdRefreshOutcome(r response) (string, bool) {
	if r.status == 202 {
		v, e := decode(r.body)
		if e == nil && len(v) == 2 && v["version"] == json.Number("1") && v["result"] == "scheduled" && r.header.Get("Content-Type") == "application/json" {
			return "scheduled", true
		}
	}
	return rulePressureRefresh(r)
}

// The barrier releases eight wrong-peer processes, sixteen pinned GETs and eight
// single-attempt refreshes. This proves finite overlap, not simultaneous handlers.
func ntpdAdmissionCohort(ctx context.Context, a *client, want object, request func(context.Context, string, string, int) bool) (NTPDCohortEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start, ready, results := make(chan struct{}), make(chan struct{}, 32), make(chan string, 32)
	var joined sync.WaitGroup
	for i := range 32 {
		joined.Go(func() {
			ready <- struct{}{}
			select {
			case <-start:
			case <-ctx.Done():
				results <- "failed"
				return
			}
			if i < 8 {
				if request(ctx, ntpdWrongProfiles[i%4], "peer", 0) {
					results <- "peer"
				} else {
					results <- "failed"
				}
				return
			}
			if i < 24 {
				v, e := api(a, ctx, namedResource+"?generation="+generation(want), 200)
				if e == nil && namedReport(v, generation(want)) && sameNamedImmutable(want, v) {
					results <- "read"
				} else {
					results <- "failed"
				}
				return
			}
			r, e := a.request(ctx, "POST", "/api/v1/refresh", "", http.Header{"X-Arxwall-Request": {"1"}})
			kind, ok := ntpdRefreshOutcome(r)
			if e == nil && ok {
				results <- kind
			} else {
				results <- "failed"
			}
		})
	}
	for range 32 {
		select {
		case <-ready:
		case <-ctx.Done():
			cancel()
			close(start)
			joined.Wait()
			return NTPDCohortEvidence{}, errContract
		}
	}
	close(start)
	joined.Wait()
	e := NTPDCohortEvidence{RefreshRequests: 8}
	for range 32 {
		switch <-results {
		case "peer":
			e.WrongPeers++
		case "read":
			e.PinnedReads++
		case "scheduled":
			e.Scheduled++
		case "coalesced":
			e.Coalesced++
		case "throttled":
			e.Throttled++
		default:
			return e, errContract
		}
	}
	if ctx.Err() != nil || e.WrongPeers != 8 || e.PinnedReads != 16 || e.Scheduled+e.Coalesced+e.Throttled != 8 || e.Scheduled+e.Coalesced == 0 || e.Throttled == 0 {
		return e, errContract
	}
	e.Bounded = true
	return e, nil
}
