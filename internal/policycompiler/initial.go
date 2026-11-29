// SPDX-License-Identifier: BSD-3-Clause
package policycompiler

import (
	"bytes"
	"crypto/sha256"
)

// InitialLineage is explicit per-instance input held by the original offline
// target owner. These nonzero values are data, not proof that the target is fresh,
// unique or free of older producers. This package never generates them.
type InitialLineage struct {
	Epoch, Event, Request, Commit [32]byte
}

// InitialBytes returns the existing ARXCF01 sequence-zero self-root record and
// the actual ARXCB01 compiler baseline it identifies. Only a Baseline obtained by
// real fixed compilation/readback can supply these bytes. They confer neither
// commissioning nor installed-policy authority. A qualified original target and
// same-child compiler owner must hand them to the private guardian writer.
func (b *Baseline) InitialBytes(lineage InitialLineage) ([368]byte, []byte, error) {
	var record [368]byte
	if b == nil || lineage.Epoch == [32]byte{} || lineage.Event == [32]byte{} ||
		lineage.Request == [32]byte{} || lineage.Commit == [32]byte{} {
		return record, nil, ErrFrame
	}
	limits := [4]int{policyLimit, factsLimit, pfLimit, reviewLimit}
	for i, p := range b.parts {
		if len(p) == 0 || len(p) > limits[i] {
			return record, nil, ErrFrame
		}
	}
	var frame bytes.Buffer
	if err := writeFrame(&frame, baselineMagic, b.parts[:]); err != nil {
		return record, nil, err
	}
	policy := sha256.Sum256(append([]byte("arxwall-policy-v1\n"), b.parts[0]...))
	bundle := sha256.Sum256(frame.Bytes())
	copy(record[:8], "ARXCF01\n")
	copy(record[8:40], lineage.Epoch[:])
	copy(record[48:80], lineage.Event[:])
	copy(record[80:112], lineage.Commit[:])
	copy(record[112:144], policy[:])
	copy(record[144:176], bundle[:])
	copy(record[176:208], policy[:])
	copy(record[208:240], bundle[:])
	copy(record[240:304], "openbsd-7.9-routed-static-publish-v1")
	copy(record[304:336], lineage.Request[:])
	copy(record[336:368], lineage.Commit[:])
	return record, frame.Bytes(), nil
}
