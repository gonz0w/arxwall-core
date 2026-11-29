// SPDX-License-Identifier: BSD-3-Clause
package policycompiler

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// This is the compiler's DATA boundary, not proof that the request came from
// root. Only the private guardian producer can establish that provenance.
func TestObservedFrameUsesProtectedIntentAndCurrentFacts(t *testing.T) {
	accepted, _ := sources(t)
	v := accepted["tcp-port-remap"]
	snapshot, err := os.ReadFile("../policy/testdata/observed-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	input := fixtureFrame("ARXCQ02\n", v.Policy, v.Facts, string(snapshot))
	var output bytes.Buffer
	if err := Compile(bytes.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	baseline, err := ReadBaseline(bytes.NewReader(output.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if string(baseline.Policy()) != v.Expected.Policy || string(baseline.PF()) != v.Expected.PF {
		t.Fatal("observed source changed independent policy/PF literals")
	}
	if !bytes.Contains(baseline.DeclaredFacts(), []byte("203.0.113.128/25")) {
		t.Fatal("protected intent was dropped")
	}
	// Fail before writing output for malformed, truncated, trailing, oversized or
	// unsupported current facts. The legacy two-section request remains separate.
	badInputs := [][]byte{input[:19], input[:len(input)-1], append(bytes.Clone(input), 0),
		fixtureFrame("ARXCQ02\n", v.Policy, v.Facts, "{}"),
		fixtureFrame("ARXCQ02\n", v.Policy, v.Facts, strings.Replace(string(snapshot), `"xflags":0`, `"xflags":32`, 1))}
	for i, limit := range []uint32{policyLimit, factsLimit, factsLimit} {
		for _, n := range []uint32{0, limit + 1, ^uint32(0)} {
			bad := bytes.Clone(input[:20])
			binary.BigEndian.PutUint32(bad[8+4*i:], n)
			badInputs = append(badInputs, bad)
		}
	}
	for _, bad := range badInputs {
		var out bytes.Buffer
		if err := Compile(bytes.NewReader(bad), &out); err == nil || out.Len() != 0 {
			t.Fatal("invalid observed frame produced output", err)
		}
	}
	var legacy bytes.Buffer
	if err := Compile(bytes.NewReader(request(v)), &legacy); err != nil || !bytes.Equal(legacy.Bytes(), reply(v)) {
		t.Fatal("observed operation changed legacy framing/output", err)
	}
}
