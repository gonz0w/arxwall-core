// SPDX-License-Identifier: BSD-3-Clause
package adminverifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// All credential bytes here are PUBLIC SYNTHETIC ascending0..31, not generated
// or loaded from a real account. Only two retained public files are read.
func TestAdministratorIndependentEnrollment(t *testing.T) {
	var epoch, commit [32]byte
	for i := range 32 {
		epoch[i], commit[i] = 0x11, 0x44
	}
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	expected, err := os.ReadFile("testdata/enrollment.bin")
	if err != nil {
		t.Fatal(err)
	}
	meta, err := os.ReadFile("testdata/independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		RecordSHA256 string `json:"record_sha256"`
		VerifierHex  string `json:"verifier_hex"`
	}
	if json.Unmarshal(meta, &oracle) != nil {
		t.Fatal("invalid independent public oracle")
	}
	digest := sha256.Sum256(expected)
	if hex.EncodeToString(digest[:]) != oracle.RecordSHA256 || len(expected) != RecordSize ||
		hex.EncodeToString(expected[72:]) != oracle.VerifierHex {
		t.Fatal("independent public enrollment changed")
	}
	record, err := Encode(secret, epoch, commit)
	if err != nil || !bytes.Equal(record[:], expected) {
		t.Fatal("encoder differs from independent literal", err)
	}
	v, err := Parse(record[:], epoch, commit)
	if err != nil || !v.Matches(secret) {
		t.Fatal("valid public literal did not compare", err)
	}
	record[72] ^= 1
	if !v.Matches(secret) {
		t.Fatal("parsed verifier aliases caller bytes")
	}
	raw[0] ^= 1
	if v.Matches(base64.RawURLEncoding.EncodeToString(raw)) {
		t.Fatal("different secret matched")
	}
	// Last character B has nonzero unused pad bits and must never normalize to A.
	for _, invalid := range []string{"", secret + "=", secret + "\n", strings.Repeat("A", 42) + "B", strings.Repeat("/", 43)} {
		if v.Matches(invalid) {
			t.Fatal("noncanonical secret matched")
		}
		if r, err := Encode(invalid, epoch, commit); err == nil || r != [RecordSize]byte{} {
			t.Fatal("noncanonical secret encoded")
		}
	}
	for _, missing := range [][2][32]byte{{{}, commit}, {epoch, {}}} {
		if r, err := Encode(secret, missing[0], missing[1]); err == nil || r != [RecordSize]byte{} {
			t.Fatal("missing lineage encoded")
		}
		if _, err := Parse(expected, missing[0], missing[1]); err == nil {
			t.Fatal("missing expected lineage accepted")
		}
	}
	for i := range 6 {
		changed := bytes.Clone(expected)
		switch i {
		case 0:
			changed[0] ^= 1
		case 1:
			changed[8] ^= 1
		case 2:
			changed[40] ^= 1
		case 3:
			clear(changed[72:])
		case 4:
			changed = changed[:len(changed)-1]
		case 5:
			changed = append(changed, 0)
		}
		if _, err := Parse(changed, epoch, commit); err == nil {
			t.Fatal("malformed/cross-lineage enrollment accepted", i)
		}
	}
	otherEpoch := epoch
	otherEpoch[0] ^= 1
	other, err := Encode(secret, otherEpoch, commit)
	if err != nil || bytes.Equal(other[72:], expected[72:]) {
		t.Fatal("verifier lacks epoch domain binding")
	}
	otherCommit := commit
	otherCommit[0] ^= 1
	other, err = Encode(secret, epoch, otherCommit)
	if err != nil || bytes.Equal(other[72:], expected[72:]) {
		t.Fatal("verifier lacks initial commit binding")
	}
	// Neither M1's machine-credential digest nor the raw secret is persisted.
	machine := sha256.Sum256([]byte(secret))
	if bytes.Equal(expected[72:], machine[:]) || bytes.Equal(expected[72:], raw) || (*Verifier)(nil).Matches(secret) || new(Verifier).Matches(secret) {
		t.Fatal("credential separation or unavailable refusal failed")
	}
}
