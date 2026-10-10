// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"errors"
	"math"
	"strings"
	"syscall"
	"testing"
)

type ruleFixture struct {
	count                     uint32
	rows                      []PFRuleCounter
	beginErr, nextErr, endErr error
	reads, ends               int
}

func (f *ruleFixture) begin() (uint32, error) { return f.count, f.beginErr }
func (f *ruleFixture) next() (PFRuleCounter, bool, error) {
	if f.nextErr != nil {
		return PFRuleCounter{}, false, f.nextErr
	}
	if f.reads == len(f.rows) {
		return PFRuleCounter{}, true, nil
	}
	row := f.rows[f.reads]
	f.reads++
	return row, false, nil
}
func (f *ruleFixture) end() error { f.ends++; return f.endErr }

func TestPFRulesLifecycleAndPrecision(t *testing.T) {
	f := &ruleFixture{count: 4, rows: []PFRuleCounter{
		{Number: 0, Label: "same label", Evaluations: math.MaxUint64, PacketsIn: math.MaxUint64, BytesOut: math.MaxUint64},
		{Number: 2}, {Number: 3, Label: "same label", StateCreations: 9007199254740993},
	}}
	r, err, poisoned := collectPFRules(f)
	if err != nil || poisoned || f.ends != 1 || r.Scope != "main-labelled-only" || r.Scanned != 3 || len(r.Counters) != 2 || r.Counters[0] != f.rows[0] || r.Counters[1] != f.rows[2] {
		t.Fatalf("lost facts or lifecycle: %+v %v %t ends=%d", r, err, poisoned, f.ends)
	}
	f = &ruleFixture{}
	r, err, poisoned = collectPFRules(f)
	if err != nil || poisoned || r.Counters == nil || len(r.Counters) != 0 || f.ends != 1 {
		t.Fatal("empty read is not a successful bounded list")
	}
}

func TestPFRulesFailureCleanup(t *testing.T) {
	cases := []struct {
		name     string
		f        ruleFixture
		want     error
		ends     int
		poisoned bool
	}{
		{"begin-denied", ruleFixture{beginErr: syscall.EACCES}, syscall.EACCES, 0, false},
		{"begin-busy", ruleFixture{beginErr: syscall.EBUSY}, ErrPFChanged, 0, false},
		{"read-denied", ruleFixture{count: 1, nextErr: syscall.EACCES}, syscall.EACCES, 1, false},
		{"reload", ruleFixture{count: 1, nextErr: syscall.EBUSY}, ErrPFChanged, 1, false},
		{"scan-limit", ruleFixture{count: MaxPFScannedRules + 1}, ErrPFLimit, 1, false},
		{"early-end", ruleFixture{count: 1}, ErrPFMalformed, 1, false},
		{"extra-row", ruleFixture{rows: []PFRuleCounter{{}}}, ErrPFMalformed, 1, false},
		{"duplicate", ruleFixture{count: 2, rows: []PFRuleCounter{{Number: 0}, {Number: 0}}}, ErrPFMalformed, 1, false},
		{"decrease", ruleFixture{count: 3, rows: []PFRuleCounter{{Number: 1}, {Number: 0}}}, ErrPFMalformed, 1, false},
		{"out-of-range", ruleFixture{count: 1, rows: []PFRuleCounter{{Number: 1}}}, ErrPFMalformed, 1, false},
		{"unterminated-long-label", ruleFixture{count: 1, rows: []PFRuleCounter{{Label: strings.Repeat("x", 64)}}}, ErrPFMalformed, 1, false},
		{"control-label", ruleFixture{count: 1, rows: []PFRuleCounter{{Label: "row\nnext"}}}, ErrPFMalformed, 1, false},
		{"invalid-utf8", ruleFixture{count: 1, rows: []PFRuleCounter{{Label: "\xff"}}}, ErrPFMalformed, 1, false},
		{"release-success-read", ruleFixture{endErr: syscall.EIO}, ErrPFRelease, 1, true},
		{"release-failed-read", ruleFixture{count: 1, nextErr: syscall.EBUSY, endErr: syscall.EIO}, ErrPFRelease, 1, true},
		{"release-overflow", ruleFixture{count: MaxPFScannedRules + 1, endErr: syscall.EIO}, ErrPFRelease, 1, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err, poisoned := collectPFRules(&c.f)
			if !errors.Is(err, c.want) || r.Scope != "" || r.Counters != nil || r.Scanned != 0 || c.f.ends != c.ends || poisoned != c.poisoned {
				t.Fatalf("failure leaked facts/ticket: %+v %v %t ends=%d", r, err, poisoned, c.f.ends)
			}
		})
	}
}

func TestPFRulesBudgets(t *testing.T) {
	for _, count := range []int{MaxPFLabelledRules, MaxPFLabelledRules + 1, MaxPFScannedRules} {
		f := &ruleFixture{count: uint32(count)}
		for i := 0; i < count; i++ {
			label := ""
			if count != MaxPFScannedRules {
				label = "same"
			}
			f.rows = append(f.rows, PFRuleCounter{Number: uint32(i), Label: label})
		}
		r, err, _ := collectPFRules(f)
		if count == MaxPFLabelledRules+1 {
			if !errors.Is(err, ErrPFLimit) || r.Counters != nil {
				t.Fatal("label overflow leaked partial facts")
			}
		} else if err != nil || r.Scanned != uint32(count) {
			t.Fatal("budget boundary refused", err)
		}
		if f.ends != 1 {
			t.Fatal("budget leaked ticket")
		}
	}
}

func TestPFRulesOwnedDescriptorRefusals(t *testing.T) {
	for _, reader := range []*PFReader{nil, {}, {opened: true, fd: -1}} {
		if _, err := reader.ReadRulesBeforePledge(); !errors.Is(err, ErrInvalidInput) {
			t.Fatal(err)
		}
	}
}

func FuzzPFRules(f *testing.F) {
	f.Add("same label", uint32(0), uint32(1))
	f.Add("\xff", uint32(0), uint32(1))
	f.Add("row\nnext", uint32(0), uint32(1))
	f.Fuzz(func(t *testing.T, label string, number, count uint32) {
		fixture := &ruleFixture{count: count, rows: []PFRuleCounter{{Number: number, Label: label}}}
		r, err, poisoned := collectPFRules(fixture)
		if fixture.ends != 1 || poisoned {
			t.Fatal("ticket lifecycle")
		}
		if err != nil {
			if r.Counters != nil || r.Scanned != 0 || r.Scope != "" {
				t.Fatal("partial failure facts")
			}
			return
		}
		if count == 0 || count > MaxPFScannedRules || number != count-1 || !validPFLabel(label) || r.Scanned != 1 || r.Scope != "main-labelled-only" {
			t.Fatal("invalid success")
		}
	})
}
