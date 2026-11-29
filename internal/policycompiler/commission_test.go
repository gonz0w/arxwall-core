// SPDX-License-Identifier: BSD-3-Clause
package policycompiler

import (
	"bytes"
	"os"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/adminverifier"
)

func TestInitialIndependentEnrolledCommission(t *testing.T) {
	frame, err := os.ReadFile("testdata/initial-baseline.bin")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("testdata/initial-commission-v2.bin")
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := os.ReadFile("../adminverifier/testdata/enrollment.bin")
	if err != nil || len(enrollment) != adminverifier.RecordSize {
		t.Fatal("public synthetic enrollment unavailable", err)
	}
	var record [adminverifier.RecordSize]byte
	copy(record[:], enrollment)
	b, err := ReadBaseline(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	var ids InitialLineage
	for i := range 32 {
		ids.Epoch[i], ids.Event[i], ids.Request[i], ids.Commit[i] = 0x11, 0x33, 0x04, 0x44
	}
	actual, err := b.InitialCommissionBytes(ids, record)
	if err != nil || !bytes.Equal(actual, expected) || len(actual) != 168+len(frame) {
		t.Fatal("actual compiler/enrollment differs from independent full packet", err)
	}
	actual[136] ^= 1
	again, err := b.InitialCommissionBytes(ids, record)
	if err != nil || !bytes.Equal(again, expected) {
		t.Fatal("commission export aliases source storage", err)
	}
	for _, i := range []int{0, 8, 40} {
		changed := record
		changed[i] ^= 1
		if out, err := b.InitialCommissionBytes(ids, changed); err == nil || out != nil {
			t.Fatal("wrong enrollment/lineage produced a packet", i)
		}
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
		if out, err := b.InitialCommissionBytes(missing, record); err == nil || out != nil {
			t.Fatal("missing explicit lineage produced a packet", i)
		}
	}
	for _, unavailable := range []*Baseline{nil, {}} {
		if out, err := unavailable.InitialCommissionBytes(ids, record); err == nil || out != nil {
			t.Fatal("unavailable compiler produced a packet")
		}
	}
}

func TestInitialIndependentV2StorageCommission(t *testing.T) {
	frame, err := os.ReadFile("testdata/initial-baseline.bin")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("testdata/initial-commission-v3.bin")
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := os.ReadFile("../adminverifier/testdata/enrollment.bin")
	if err != nil || len(enrollment) != adminverifier.RecordSize {
		t.Fatal("public synthetic enrollment unavailable", err)
	}
	var record [adminverifier.RecordSize]byte
	copy(record[:], enrollment)
	b, err := ReadBaseline(bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	var instance [32]byte
	var ids InitialLineage
	for i := range 32 {
		instance[i] = 0x66
		ids.Epoch[i], ids.Event[i], ids.Request[i], ids.Commit[i] = 0x11, 0x33, 0x04, 0x44
	}
	actual, err := b.InitialV2CommissionBytes(instance, ids, record)
	if err != nil || !bytes.Equal(actual, expected) || len(actual) != 200+len(frame) {
		t.Fatal("V2 storage input differs from independent full packet", err)
	}
	actual[8] ^= 1
	actual[168] ^= 1
	again, err := b.InitialV2CommissionBytes(instance, ids, record)
	if err != nil || !bytes.Equal(again, expected) {
		t.Fatal("V2 export aliases supplied material", err)
	}
	if out, err := b.InitialV2CommissionBytes([32]byte{}, ids, record); err == nil || out != nil {
		t.Fatal("missing explicit instance produced a packet")
	}
	changed := record
	changed[40] ^= 1
	if out, err := b.InitialV2CommissionBytes(instance, ids, changed); err == nil || out != nil {
		t.Fatal("different enrollment lineage produced a packet")
	}
	ids.Request = [32]byte{}
	if out, err := b.InitialV2CommissionBytes(instance, ids, record); err == nil || out != nil {
		t.Fatal("missing explicit lineage produced a packet")
	}
	for _, unavailable := range []*Baseline{nil, {}} {
		if out, err := unavailable.InitialV2CommissionBytes(instance, ids, record); err == nil || out != nil {
			t.Fatal("unavailable compiler produced V2 input")
		}
	}
}
