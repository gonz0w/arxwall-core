// SPDX-License-Identifier: BSD-3-Clause
// Package policycompiler connects one fixed compiler operation to bounded byte
// streams. Its output is policy data, never installed-policy or caller authority.
package policycompiler

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"

	"github.com/gonz0w/arxwall-core/internal/policy"
)

const (
	requestMagic  = "ARXCQ01\n"
	baselineMagic = "ARXCB01\n"
	policyLimit   = 256 * 1024
	factsLimit    = 64 * 1024
	pfLimit       = 1 << 20
	reviewLimit   = 2 << 20
)

var (
	ErrFrame    = errors.New("invalid fixed compiler frame")
	ErrMismatch = errors.New("fixed compiler output mismatch")
)

// Baseline contains the initial policy's actual compiler inputs and outputs.
// Readback corroborates their consistency only. No instance enrollment, installed
// map, producer lineage, native PF, verifier or commissioning proof is issued.
// The zero value is unavailable; all exports detach storage.
type Baseline struct{ parts [4][]byte }

func (b *Baseline) part(i int) []byte {
	if b == nil {
		return nil
	}
	return slices.Clone(b.parts[i])
}
func (b *Baseline) Policy() []byte        { return b.part(0) }
func (b *Baseline) DeclaredFacts() []byte { return b.part(1) }
func (b *Baseline) PF() []byte            { return b.part(2) }
func (b *Baseline) Review() []byte        { return b.part(3) }

// Compile reads exactly one framed policy/facts request and emits one complete
// baseline. CompilePublications is the only operation, regardless of supplied
// intent. No caller-selected compiler, raw PF, path, process or descriptor field
// exists. Refusals before output have no reply; write errors leave unknown output
// and must never be treated as a usable baseline.
func Compile(in io.Reader, out io.Writer) error {
	var prefix [8]byte
	if _, err := io.ReadFull(in, prefix[:]); err != nil {
		return err
	}
	magic := string(prefix[:])
	limits := []int{policyLimit, factsLimit}
	if magic == "ARXCQ02\n" {
		limits = append(limits, factsLimit)
	} else if magic != requestMagic {
		return ErrFrame
	}
	parts, err := readFrame(io.MultiReader(bytes.NewReader(prefix[:]), in), magic, limits)
	if err != nil {
		return err
	}
	candidate, err := policy.ParseCandidate(parts[0])
	if err != nil {
		return err
	}
	facts := parts[1]
	if magic == "ARXCQ02\n" {
		facts, err = policy.FactsFromObserved(candidate, parts[1], parts[2])
		if err != nil {
			return err
		}
	}
	preview, err := policy.CompilePublications(candidate, facts)
	if err != nil {
		return err
	}
	return writeFrame(out, baselineMagic, [][]byte{
		candidate.Canonical(), facts, preview.PF(), preview.Canonical(),
	})
}

// ReadBaseline accepts only a complete frame whose canonical policy and exact
// PF/review bytes agree with the same fixed compiler, including its existing
// policy/facts/compiler/output identities. It recompiles supplied source; it
// does not trust a submitted hash or report as a substitute for compilation.
// A future protected launcher must separately prove executable/input custody,
// installed-map authority and old-producer retirement before native use.
func ReadBaseline(in io.Reader) (*Baseline, error) {
	parts, err := readFrame(in, baselineMagic, []int{policyLimit, factsLimit, pfLimit, reviewLimit})
	if err != nil {
		return nil, err
	}
	candidate, err := policy.ParseCandidate(parts[0])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(parts[0], candidate.Canonical()) {
		return nil, ErrMismatch
	}
	preview, err := policy.CompilePublications(candidate, parts[1])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(parts[2], preview.PF()) || !bytes.Equal(parts[3], preview.Canonical()) {
		return nil, ErrMismatch
	}
	return &Baseline{parts: [4][]byte{parts[0], parts[1], parts[2], parts[3]}}, nil
}

func readFrame(in io.Reader, magic string, limits []int) ([][]byte, error) {
	header := make([]byte, len(magic)+4*len(limits))
	if _, err := io.ReadFull(in, header); err != nil {
		return nil, err
	}
	if string(header[:len(magic)]) != magic {
		return nil, ErrFrame
	}
	// Validate every length before allocating/reading any body.
	sizes := make([]int, len(limits))
	for i, limit := range limits {
		n := binary.BigEndian.Uint32(header[len(magic)+4*i:])
		if n == 0 || uint64(n) > uint64(limit) {
			return nil, ErrFrame
		}
		sizes[i] = int(n)
	}
	parts := make([][]byte, len(limits))
	for i, size := range sizes {
		parts[i] = make([]byte, size)
		if _, err := io.ReadFull(in, parts[i]); err != nil {
			return nil, err
		}
	}
	var extra [1]byte
	if n, err := io.ReadFull(in, extra[:]); n != 0 || err != io.EOF {
		return nil, ErrFrame
	}
	return parts, nil
}

func writeFrame(out io.Writer, magic string, parts [][]byte) error {
	frame := make([]byte, len(magic)+4*len(parts))
	copy(frame, magic)
	for i, part := range parts {
		binary.BigEndian.PutUint32(frame[len(magic)+4*i:], uint32(len(part)))
	}
	for _, part := range parts {
		frame = append(frame, part...)
	}
	n, err := out.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
