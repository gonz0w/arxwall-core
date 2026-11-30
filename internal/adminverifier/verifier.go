// SPDX-License-Identifier: BSD-3-Clause
// Package adminverifier encodes and compares first-install administrator
// credential data. It does not establish caller, transport or target authority.
package adminverifier

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
)

const RecordSize = 104

var ErrEnrollment = errors.New("invalid administrator enrollment")

// Verifier contains only the protected enrollment record. Parsing one neither
// authenticates its source nor proves that its epoch is current.
type Verifier struct{ record [RecordSize]byte }

// Encode returns ARXAV01 with a verifier of a canonical 43-character URL-base64
// 256-bit operator-held secret. It generates/stores no secret and accepts no M1
// management credential authority. The initial epoch and commit are explicit
// nonzero first-install inputs, not freshness proofs.
func Encode(secret string, epoch, initialCommit [32]byte) ([RecordSize]byte, error) {
	var record [RecordSize]byte
	if epoch == [32]byte{} || initialCommit == [32]byte{} {
		return record, ErrEnrollment
	}
	digest, ok := hash(secret, epoch, initialCommit)
	if !ok {
		return record, ErrEnrollment
	}
	copy(record[:8], "ARXAV01\n")
	copy(record[8:40], epoch[:])
	copy(record[40:72], initialCommit[:])
	copy(record[72:], digest[:])
	return record, nil
}

// Parse checks exact bytes and expected initial lineage supplied by the owner.
// It provides credential comparison only; no transport/caller/path proof follows.
func Parse(record []byte, epoch, initialCommit [32]byte) (*Verifier, error) {
	if len(record) != RecordSize || string(record[:8]) != "ARXAV01\n" ||
		epoch == [32]byte{} || initialCommit == [32]byte{} ||
		subtle.ConstantTimeCompare(record[8:40], epoch[:]) != 1 ||
		subtle.ConstantTimeCompare(record[40:72], initialCommit[:]) != 1 ||
		subtle.ConstantTimeCompare(record[72:], make([]byte, 32)) == 1 {
		return nil, ErrEnrollment
	}
	v := new(Verifier)
	copy(v.record[:], record)
	return v, nil
}

// Matches compares a supplied secret in constant time after strict decoding.
// The independent verifier must separately prove the new authenticated direct-
// LAN connection and bind the guardian challenge. No session is issued here.
func (v *Verifier) Matches(secret string) bool {
	if v == nil {
		return false
	}
	var epoch, commit [32]byte
	copy(epoch[:], v.record[8:40])
	copy(commit[:], v.record[40:72])
	digest, ok := hash(secret, epoch, commit)
	return ok && subtle.ConstantTimeCompare(digest[:], v.record[72:]) == 1
}

func hash(secret string, epoch, commit [32]byte) ([32]byte, bool) {
	if len(secret) != 43 {
		return [32]byte{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != secret {
		clear(raw)
		return [32]byte{}, false
	}
	h := sha256.New()
	h.Write([]byte("arxwall-admin-secret-v1\n"))
	h.Write(epoch[:])
	h.Write(commit[:])
	h.Write(raw)
	clear(raw)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, true
}
