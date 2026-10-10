// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"errors"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const (
	MaxPFScannedRules  = 4096
	MaxPFLabelledRules = 512
	MaxPFLabelBytes    = 63
)

var (
	ErrPFLimit     = errors.New("PF rule read limit exceeded")
	ErrPFMalformed = errors.New("malformed PF rule read")
	ErrPFChanged   = errors.New("PF rule read busy or rules changed")
	ErrPFRelease   = errors.New("PF rule ticket release failed; reader closed")
)

// PFRuleCounter identifies a main-ruleset row within one read, not across reloads.
// Duplicate labels are allowed. Counters are raw uint64 values, never rates.
type PFRuleCounter struct {
	Number         uint32 `json:"number"`
	Label          string `json:"label"`
	Evaluations    uint64 `json:"evaluations"`
	PacketsIn      uint64 `json:"packets_in"`
	BytesIn        uint64 `json:"bytes_in"`
	PacketsOut     uint64 `json:"packets_out"`
	BytesOut       uint64 `json:"bytes_out"`
	StateCreations uint64 `json:"state_creations"`
}

type PFRules struct {
	Scope    string          `json:"scope"`
	Scanned  uint32          `json:"scanned"`
	Counters []PFRuleCounter `json:"counters"`
}

// ReadRulesBeforePledge returns only labelled main rules, without partial facts.
// OpenBSD's pf pledge does not allow the required rule-read ioctls. This method
// belongs only in a fixed, short-lived collection phase after privilege drop and
// empty unveil, BEFORE pledge. Close the descriptor before pledging and handing
// off results. Never call this from the existing permanently pledged helper.
// A future dedicated worker/broker must also enforce a process deadline.
func (reader *PFReader) ReadRulesBeforePledge() (PFRules, error) {
	if reader == nil {
		return PFRules{}, ErrInvalidInput
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if !reader.opened || reader.fd < 0 {
		return PFRules{}, ErrInvalidInput
	}
	result, err, poisoned := readPFRules(reader.fd)
	if poisoned {
		_ = closePF(reader.fd)
		reader.fd = -1
	}
	return result, err
}

type pfRulesSession interface {
	begin() (uint32, error)
	next() (PFRuleCounter, bool, error)
	end() error
}

// collectPFRules owns a single ticket. Typed test sessions exercise every failure
// path; only the native implementation can choose the fixed read ioctls.
func collectPFRules(session pfRulesSession) (result PFRules, err error, poisoned bool) {
	count, err := session.begin()
	if err != nil {
		return PFRules{}, pfRulesError(err), false
	}
	defer func() {
		if session.end() != nil {
			result, err, poisoned = PFRules{}, ErrPFRelease, true
		}
	}()
	if count > MaxPFScannedRules {
		return PFRules{}, ErrPFLimit, false
	}
	result = PFRules{Scope: "main-labelled-only", Counters: make([]PFRuleCounter, 0)}
	var previous uint32
	for {
		row, done, readErr := session.next()
		if readErr != nil {
			return PFRules{}, pfRulesError(readErr), false
		}
		if done {
			if (count == 0 && result.Scanned != 0) || (count != 0 && (result.Scanned == 0 || previous != count-1)) {
				return PFRules{}, ErrPFMalformed, false
			}
			return result, nil, false
		}
		if result.Scanned >= MaxPFScannedRules {
			return PFRules{}, ErrPFLimit, false
		}
		if row.Number >= count || (result.Scanned != 0 && row.Number <= previous) || !validPFLabel(row.Label) {
			return PFRules{}, ErrPFMalformed, false
		}
		previous = row.Number
		result.Scanned++
		if row.Label == "" {
			continue
		}
		if len(result.Counters) == MaxPFLabelledRules {
			return PFRules{}, ErrPFLimit, false
		}
		result.Counters = append(result.Counters, row)
	}
}

func validPFLabel(label string) bool {
	if len(label) > MaxPFLabelBytes || !utf8.ValidString(label) {
		return false
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func pfRulesError(err error) error {
	if errors.Is(err, syscall.EBUSY) {
		return ErrPFChanged
	}
	return err
}
