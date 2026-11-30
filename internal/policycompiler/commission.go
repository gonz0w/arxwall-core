// SPDX-License-Identifier: BSD-3-Clause
package policycompiler

import "github.com/gonz0w/arxwall-core/internal/adminverifier"

// InitialCommissionBytes binds the actual compiled baseline and explicit initial
// lineage to verifier-only ARXCI02 input. The caller retains the operator secret;
// this method never receives it. The original target/compiler owner still must
// supply real custody, successful child wait and readback through the closed
// admission boundary. Wire bytes cannot establish any of those authorities.
func (b *Baseline) InitialCommissionBytes(lineage InitialLineage, enrollment [adminverifier.RecordSize]byte) ([]byte, error) {
	if _, err := adminverifier.Parse(enrollment[:], lineage.Epoch, lineage.Commit); err != nil {
		return nil, ErrFrame
	}
	_, baseline, err := b.InitialBytes(lineage)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, 168, 168+len(baseline))
	copy(packet[:8], "ARXCI02\n")
	copy(packet[8:40], lineage.Epoch[:])
	copy(packet[40:72], lineage.Event[:])
	copy(packet[72:104], lineage.Request[:])
	copy(packet[104:136], lineage.Commit[:])
	copy(packet[136:168], enrollment[72:])
	return append(packet, baseline...), nil
}

// InitialV2CommissionBytes selects fresh V2 storage explicitly through ARXCI03.
// Instance is data from the original offline target owner, not a freshness or
// unique-instance proof. Legacy ARXCI02 remains unchanged. No secret is received
// or generated, and valid bytes cannot establish target/compiler/boot authority.
func (b *Baseline) InitialV2CommissionBytes(instance [32]byte, lineage InitialLineage, enrollment [adminverifier.RecordSize]byte) ([]byte, error) {
	if instance == [32]byte{} {
		return nil, ErrFrame
	}
	legacy, err := b.InitialCommissionBytes(lineage, enrollment)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, len(legacy)+32)
	copy(packet[:8], "ARXCI03\n")
	copy(packet[8:40], instance[:])
	copy(packet[40:], legacy[8:])
	return packet, nil
}
