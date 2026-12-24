//go:build gatewayfixture

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/binary"
)

// The selector is an invalidation signal only. Admission always requires
// the installed idle guardian and exact independently trusted file matches.
type selection [160]byte

func settled(raw []byte) (selection, bool) {
	if len(raw) != len(selection{}) || !bytes.Equal(raw[:8], []byte("ARXCS02\n")) || (raw[80] != 'B' && raw[80] != 'T') {
		return selection{}, false
	}
	return selection(raw), true
}

// Publication precedes the last listener check. Only the immediate pending
// successor in the same boot can hold an already running group through it.
func (s selection) preparing(raw []byte) bool {
	if len(raw) != len(s) || raw[80] != 'P' || !bytes.Equal(raw[:72], s[:72]) {
		return false
	}
	seq := binary.BigEndian.Uint64(s[72:80])
	return seq != ^uint64(0) && binary.BigEndian.Uint64(raw[72:80]) == seq+1
}
