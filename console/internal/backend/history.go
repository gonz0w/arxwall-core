// SPDX-License-Identifier: BSD-3-Clause
package backend

import (
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// History DTOs preserve absence and exact integers independently of Core code.
type Totals struct {
	Received string `json:"received_bytes"`
	Sent     string `json:"sent_bytes"`
}
type Delta struct {
	Totals
	Elapsed string `json:"elapsed_ns"`
}
type Identity struct {
	Index  *uint32 `json:"index"`
	MTU    *uint32 `json:"mtu"`
	Domain *uint32 `json:"routing_domain"`
	Flags  *uint32 `json:"flags"`
}
type Sample struct {
	Generation         string    `json:"generation"`
	CounterStatus      string    `json:"counter_status"`
	InterfaceStatus    string    `json:"interface_status"`
	CounterStarted     time.Time `json:"counter_started"`
	CounterCompleted   time.Time `json:"counter_completed"`
	InterfaceStarted   time.Time `json:"interface_started"`
	InterfaceCompleted time.Time `json:"interface_completed"`
	Continuity         string    `json:"continuity"`
	Totals             *Totals   `json:"totals"`
	Identity           *Identity `json:"identity"`
	Delta              *Delta    `json:"delta"`
}
type History struct {
	Interface     string   `json:"interface"`
	MaxSamples    int      `json:"max_samples"`
	WindowSeconds int      `json:"window_seconds"`
	Samples       []Sample `json:"samples"`
}

func InterfaceName(value string) bool {
	if value == "" || len(value) > 256 || !utf8.ValidString(value) {
		return false
	}
	for _, c := range value {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}
func HistoryQuery(raw string) (url.Values, error) {
	if len(raw) > 512 {
		return nil, ErrQuery
	}
	q, err := url.ParseQuery(raw)
	if err != nil || !InterfaceName(q.Get("interface")) {
		return nil, ErrQuery
	}
	for key, values := range q {
		if len(values) != 1 {
			return nil, ErrQuery
		}
		if key == "interface" {
			continue
		}
		if key != "generation" || !Generation(values[0]) {
			return nil, ErrQuery
		}
	}
	// Encoding can expand a valid Unicode/punctuation name beyond the wire cap.
	if len(q.Encode()) > 512 {
		return nil, ErrQuery
	}
	return q, nil
}
func sourceSequence(id string) uint64 {
	parts := strings.Split(id, ".")
	if len(parts) != 2 {
		return 0
	}
	n, _ := strconv.ParseUint(parts[1], 10, 64)
	return n
}
func sameIdentity(a, b *Identity) bool {
	return a != nil && b != nil && a.Index != nil && a.MTU != nil && a.Domain != nil && a.Flags != nil &&
		b.Index != nil && b.MTU != nil && b.Domain != nil && b.Flags != nil &&
		*a.Index == *b.Index && *a.MTU == *b.MTU && *a.Domain == *b.Domain && *a.Flags == *b.Flags
}
func knownContinuity(s string) bool {
	switch s {
	case "baseline", "continuous", "counter-reset", "identity-changed", "timing-gap", "identity-unavailable", "counter-unavailable", "interface-missing":
		return true
	}
	return false
}
func uintValue(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }

// RateInterval is deliberately conservative: unknown statuses or continuity
// suppress estimates, even when a future server attaches a delta.
func RateInterval(previous, current Sample) bool {
	if current.Continuity != "continuous" || !knownContinuity(previous.Continuity) ||
		previous.CounterStatus != "ready" || previous.InterfaceStatus != "ready" ||
		current.CounterStatus != "ready" || current.InterfaceStatus != "ready" ||
		previous.Totals == nil || current.Totals == nil || current.Delta == nil || !sameIdentity(previous.Identity, current.Identity) {
		return false
	}
	elapsed := current.CounterCompleted.Sub(previous.CounterCompleted)
	if elapsed <= 0 || elapsed > 30*time.Second || current.CounterStarted.Before(previous.CounterCompleted) ||
		current.CounterCompleted.Before(current.CounterStarted) || previous.CounterCompleted.Before(previous.CounterStarted) {
		return false
	}
	a, b, d := previous.Totals, current.Totals, current.Delta
	if !decimal(a.Received) || !decimal(a.Sent) || !decimal(b.Received) || !decimal(b.Sent) || !decimal(d.Received) || !decimal(d.Sent) || !decimal(d.Elapsed) {
		return false
	}
	return uintValue(b.Received) >= uintValue(a.Received) && uintValue(b.Sent) >= uintValue(a.Sent) &&
		uintValue(b.Received)-uintValue(a.Received) == uintValue(d.Received) &&
		uintValue(b.Sent)-uintValue(a.Sent) == uintValue(d.Sent) && uintValue(d.Elapsed) == uint64(elapsed)
}
func validHistory(d Document) bool {
	h, m := d.History, d.Observation
	if h == nil || m == nil || !validSection(d.Interfaces) || !validSection(d.Counters) ||
		!InterfaceName(h.Interface) || h.MaxSamples != 360 || h.WindowSeconds != 3600 || len(h.Samples) < 1 || len(h.Samples) > 360 ||
		m.Completed.IsZero() || m.Started.IsZero() || m.Completed.Before(m.Started) {
		return false
	}
	prefix := strings.Split(m.Generation, ".")[0] + "."
	var last uint64
	for i, s := range h.Samples {
		n := sourceSequence(s.Generation)
		if !Generation(s.Generation) || !strings.HasPrefix(s.Generation, prefix) || n <= last || n > sourceSequence(m.Generation) {
			return false
		}
		last = n
		for _, value := range []string{s.CounterStatus, s.InterfaceStatus, s.Continuity} {
			if value == "" || len(value) > 64 || !utf8.ValidString(value) {
				return false
			}
		}
		for _, value := range []time.Time{s.CounterStarted, s.CounterCompleted, s.InterfaceStarted, s.InterfaceCompleted} {
			if value.IsZero() || value.Location() != time.UTC {
				return false
			}
		}
		if s.CounterCompleted.After(m.Completed) || s.CounterCompleted.Before(m.Completed.Add(-time.Hour)) {
			return false
		}
		if s.Totals != nil && (!decimal(s.Totals.Received) || !decimal(s.Totals.Sent)) {
			return false
		}
		if knownFailure(s.CounterStatus) && s.Totals != nil {
			return false
		}
		if s.Identity != nil && (s.Identity.Index == nil || s.Identity.MTU == nil || s.Identity.Domain == nil || s.Identity.Flags == nil) {
			return false
		}
		if s.Delta != nil && (!decimal(s.Delta.Received) || !decimal(s.Delta.Sent) || !decimal(s.Delta.Elapsed)) {
			return false
		}
		if i == 0 && s.Delta != nil {
			return false
		}
		if knownContinuity(s.Continuity) && s.Continuity != "continuous" && s.Delta != nil {
			return false
		}
		if s.Continuity == "continuous" && s.CounterStatus == "ready" && s.InterfaceStatus == "ready" &&
			(i == 0 || knownContinuity(h.Samples[i-1].Continuity) && knownStatus(h.Samples[i-1].CounterStatus) && knownStatus(h.Samples[i-1].InterfaceStatus) && !RateInterval(h.Samples[i-1], s)) {
			return false
		}
	}
	return true
}

func knownFailure(s string) bool {
	switch s {
	case "unsupported", "permission-denied", "timeout", "malformed-output", "limit-exceeded", "native-error", "not-collected", "canceled":
		return true
	}
	return false
}

func knownStatus(s string) bool { return s == "ready" || knownFailure(s) }
