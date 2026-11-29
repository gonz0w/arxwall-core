// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/policycompiler"
)

type forbiddenIO struct{ testing *testing.T }

func (f forbiddenIO) Read([]byte) (int, error) {
	f.testing.Fatal("argument refusal read input")
	return 0, nil
}
func (f forbiddenIO) Write([]byte) (int, error) {
	f.testing.Fatal("argument refusal wrote output")
	return 0, nil
}

func TestFixedEntryRejectsAllArgumentsBeforeIO(t *testing.T) {
	for _, args := range [][]string{{"--profile=other"}, {"/etc/pf.conf"}, {"--help"}, {"3"}} {
		if err := run(args, forbiddenIO{t}, forbiddenIO{t}); !errors.Is(err, policycompiler.ErrFrame) {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := run(nil, bytes.NewReader([]byte("pass quick all")), &out); err == nil || out.Len() != 0 {
		t.Fatal("raw PF accepted")
	}
}

func TestFixedEntryCompilesIndependentSources(t *testing.T) {
	data, err := os.ReadFile("../../internal/policy/testdata/publication-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var sources struct {
		Accepted []struct {
			Policy   string `json:"policy_json"`
			Facts    string `json:"facts_json"`
			Expected struct {
				PF string `json:"pf_utf8"`
			} `json:"expected"`
		}
	}
	if err := json.Unmarshal(data, &sources); err != nil {
		t.Fatal(err)
	}
	if len(sources.Accepted) != 33 {
		t.Fatal("missing frozen sources")
	}
	v := sources.Accepted[0]
	request := []byte("ARXCQ01\n")
	request = binary.BigEndian.AppendUint32(request, uint32(len(v.Policy)))
	request = binary.BigEndian.AppendUint32(request, uint32(len(v.Facts)))
	request = append(request, v.Policy...)
	request = append(request, v.Facts...)
	var out bytes.Buffer
	if err := run(nil, bytes.NewReader(request), &out); err != nil {
		t.Fatal(err)
	}
	baseline, err := policycompiler.ReadBaseline(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if string(baseline.PF()) != v.Expected.PF {
		t.Fatal("entry did not reach the fixed existing compiler")
	}
}
