// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"bytes"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func fixture() openbsd.PFRules {
	return openbsd.PFRules{Scope: "main-labelled-only", Scanned: 5, Counters: []openbsd.PFRuleCounter{
		{Number: 1, Label: "same label", Evaluations: math.MaxUint64, BytesIn: 9007199254740993},
		{Number: 4, Label: "same label", BytesOut: math.MaxUint64},
	}}
}

func TestFramePrecisionScopeAndCanonicalRefusals(t *testing.T) {
	rules := fixture()
	data, err := Encode(rules)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := Decode(data)
	if err != nil || !reflect.DeepEqual(actual, rules) {
		t.Fatal("lost exact counters or scope", err)
	}
	bad := [][]byte{
		append(append([]byte{}, data...), '\n'), append(append([]byte{}, data...), data...),
		bytes.Replace(data, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(data, []byte(`"version":1`), []byte(`"version":null`), 1),
		bytes.Replace(data, []byte(`"version":1`), []byte(`"version":2`), 1),
		bytes.Replace(data, []byte(`"version":1`), []byte(`"version":1,"path":"/dev/pf"`), 1),
		bytes.Replace(data, []byte(`"number":1`), []byte(`"number":1,"number":1`), 1),
		bytes.Replace(data, []byte(`"number":1`), []byte(`"number":1,"ioctl":123`), 1),
		bytes.Replace(data, []byte(`"number":1,`), nil, 1),
		bytes.Replace(data, []byte(`"bytes_in":9007199254740993`), []byte(`"bytes_in":18446744073709551616`), 1),
		bytes.Replace(data, []byte(`"bytes_in":9007199254740993`), []byte(`"bytes_in":9e3`), 1),
		bytes.Replace(data, []byte(`"same label"`), []byte(`"\ud800"`), 1),
		[]byte(`{"version":1,"rules":{"scope":"main-labelled-only","scanned":0,"counters":null}}`),
		[]byte(`{"version":1,"rules":{"scope":"main-labelled-only","scanned":4096,"counters":[` + strings.Repeat("{},", 512) + `{ }]}}`),
		[]byte{0xff}, make([]byte, MaxFrameBytes+1), nil,
	}
	for i, input := range bad {
		got, err := Decode(input)
		if err == nil || !reflect.DeepEqual(got, openbsd.PFRules{}) {
			t.Fatalf("case %d accepted or returned partial facts", i)
		}
	}
	empty := openbsd.PFRules{Scope: "main-labelled-only", Counters: []openbsd.PFRuleCounter{}}
	data, err = Encode(empty)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil || got.Counters == nil || len(got.Counters) != 0 {
		t.Fatal("empty success became absence")
	}
}

func TestFrameWorstCaseAndBudgets(t *testing.T) {
	rules := openbsd.PFRules{Scope: "main-labelled-only", Scanned: openbsd.MaxPFScannedRules, Counters: make([]openbsd.PFRuleCounter, openbsd.MaxPFLabelledRules)}
	for i := range rules.Counters {
		rules.Counters[i] = openbsd.PFRuleCounter{Number: uint32(i), Label: strings.Repeat("<", openbsd.MaxPFLabelBytes),
			Evaluations: math.MaxUint64, PacketsIn: math.MaxUint64, BytesIn: math.MaxUint64,
			PacketsOut: math.MaxUint64, BytesOut: math.MaxUint64, StateCreations: math.MaxUint64}
	}
	data, err := Encode(rules)
	if err != nil || len(data) > MaxFrameBytes {
		t.Fatal("maximum escaping/counter fixture did not fit", err)
	}
	got, err := Decode(data)
	if err != nil || !reflect.DeepEqual(got, rules) {
		t.Fatal("maximum fixture did not round-trip", err)
	}
	for _, change := range []func(*openbsd.PFRules){
		func(r *openbsd.PFRules) { r.Scanned++ },
		func(r *openbsd.PFRules) { r.Counters = append(r.Counters, r.Counters[0]) },
		func(r *openbsd.PFRules) { r.Scope = "all-anchors" },
		func(r *openbsd.PFRules) { r.Scanned = 1 },
		func(r *openbsd.PFRules) { r.Counters[0].Number = 4096 },
		func(r *openbsd.PFRules) { r.Counters[1].Number = r.Counters[0].Number },
		func(r *openbsd.PFRules) { r.Counters[0].Label = "" },
		func(r *openbsd.PFRules) { r.Counters[0].Label = strings.Repeat("a", 64) },
		func(r *openbsd.PFRules) { r.Counters[0].Label = "bad\x00label" },
		func(r *openbsd.PFRules) { r.Counters[0].Label = string([]byte{0xff}) },
	} {
		copy := rules
		copy.Counters = append([]openbsd.PFRuleCounter{}, rules.Counters...)
		change(&copy)
		if data, err := Encode(copy); err == nil || data != nil {
			t.Fatal("invalid rules encoded")
		}
	}
}

func FuzzWorkerFrame(f *testing.F) {
	seed, _ := Encode(fixture())
	f.Add(seed)
	f.Add([]byte(`{"version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		actual, err := Decode(data)
		if err != nil {
			if !reflect.DeepEqual(actual, openbsd.PFRules{}) {
				t.Fatal("partial failure")
			}
			return
		}
		encoded, err := Encode(actual)
		if err != nil || !bytes.Equal(encoded, data) {
			t.Fatal("noncanonical accepted")
		}
	})
}
