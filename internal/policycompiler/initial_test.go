// SPDX-License-Identifier: BSD-3-Clause
package policycompiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestInitialIndependentCompilerMaterial(t *testing.T) {
	frame, err := os.ReadFile("testdata/initial-baseline.bin")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("testdata/initial-record.bin")
	if err != nil {
		t.Fatal(err)
	}
	meta, err := os.ReadFile("testdata/initial-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		BaselineHash string `json:"baseline_sha256"`
		RecordHash   string `json:"record_sha256"`
	}
	if err := json.Unmarshal(meta, &oracle); err != nil {
		t.Fatal(err)
	}
	for i, b := range [][]byte{frame, expected} {
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != []string{oracle.BaselineHash, oracle.RecordHash}[i] {
			t.Fatal("independent initial fixture changed")
		}
	}
	// ReadBaseline runs the actual fixed policy compiler over the independent
	// source/PF/review. Serialized fixture bytes are not accepted as authority.
	b, err := ReadBaseline(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	var ids InitialLineage
	for i := range 32 {
		ids.Epoch[i], ids.Event[i], ids.Request[i], ids.Commit[i] = 0x11, 0x33, 0x04, 0x44
	}
	record, actual, err := b.InitialBytes(ids)
	if err != nil || !bytes.Equal(record[:], expected) || !bytes.Equal(actual, frame) {
		t.Fatal("actual compiled baseline/initial record differs from independent bytes", err)
	}
	actual[0] ^= 1
	record[0] ^= 1
	again, unchanged, err := b.InitialBytes(ids)
	if err != nil || !bytes.Equal(again[:], expected) || !bytes.Equal(unchanged, frame) {
		t.Fatal("initial exports alias source storage", err)
	}
	for i := range 4 {
		missing := ids
		switch i {
		case 0:
			missing.Epoch = [32]byte{}
		case 1:
			missing.Event = [32]byte{}
		case 2:
			missing.Request = [32]byte{}
		case 3:
			missing.Commit = [32]byte{}
		}
		if record, output, err := b.InitialBytes(missing); err == nil || record != [368]byte{} || output != nil {
			t.Fatal("missing per-instance lineage produced material")
		}
	}
	for _, empty := range []*Baseline{nil, {}} {
		if record, output, err := empty.InitialBytes(ids); err == nil || record != [368]byte{} || output != nil {
			t.Fatal("unavailable baseline produced initial material")
		}
	}
}
