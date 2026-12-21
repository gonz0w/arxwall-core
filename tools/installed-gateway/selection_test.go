//go:build gatewayfixture

// SPDX-License-Identifier: BSD-3-Clause
package main

import "testing"

func TestSelectionInvalidation(t *testing.T) {
	var raw selection
	copy(raw[:], "ARXCS02\n")
	for _, kind := range []byte{'P', 'B', 'T', 0, 'X'} {
		raw[80] = kind
		if _, ok := settled(raw[:]); ok != (kind == 'T' || kind == 'B') {
			t.Fatal(kind)
		}
	}
	raw[80] = 'T'
	before, _ := settled(raw[:])
	raw[79]++
	after, ok := settled(raw[:])
	if !ok || before == after {
		t.Fatal("sequence change ignored")
	}
	for _, bad := range [][]byte{nil, raw[:159], append(raw[:], 0), make([]byte, 160)} {
		if _, ok := settled(bad); ok {
			t.Fatal("accepted malformed record")
		}
	}
}

func TestOnlyImmediatePendingSuccessorCanHoldListeners(t *testing.T) {
	var s selection
	copy(s[:], "ARXCS02\n")
	s[80] = 'T'
	s[79] = 6
	next := s
	next[80] = 'P'
	next[79]++
	if !s.preparing(next[:]) {
		t.Fatal("lost immediate successor")
	}
	for _, i := range []int{0, 8, 40, 79, 80} {
		changed := next
		changed[i]++
		if s.preparing(changed[:]) {
			t.Fatal("accepted changed field", i)
		}
	}
	if s.preparing(next[:159]) || s.preparing(nil) {
		t.Fatal("accepted truncation")
	}
	for i := 72; i < 80; i++ {
		s[i] = 255
		next[i] = 0
	}
	if s.preparing(next[:]) {
		t.Fatal("wrapped sequence")
	}
}
