// SPDX-License-Identifier: BSD-3-Clause
package pfruleworker

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

// Fixture evidence is valid only after both payload and ancillary bytes were
// accepted by the actual syscall. A failed send cannot qualify a receiver denial.
func transportFixtureSend(write func([]byte, []byte) (int, int, error), data, control []byte) error {
	n, oob, err := write(data, control)
	if err != nil {
		return err
	}
	if len(data) == 0 || n != len(data) || oob != len(control) {
		return fmt.Errorf("incomplete fixture transfer")
	}
	return nil
}

func TestTransportFixtureCannotQualifyReceiverFromFailedOrPartialSend(t *testing.T) {
	payload, rights := []byte("request"), []byte("rights")
	for _, result := range []struct {
		n, oob int
		err    error
	}{
		{0, 0, syscall.E2BIG}, {len(payload), len(rights), syscall.E2BIG},
		{len(payload) - 1, len(rights), nil}, {len(payload), 0, nil},
		{-1, len(rights), nil}, {len(payload) + 1, len(rights), nil}, {len(payload), len(rights) + 1, nil},
	} {
		calls := 0
		write := func(data, control []byte) (int, int, error) {
			calls++
			if string(data) != "request" || string(control) != "rights" {
				t.Fatal("fixture input displaced")
			}
			return result.n, result.oob, result.err
		}
		if err := transportFixtureSend(write, payload, rights); err == nil || calls != 1 {
			t.Fatal("failed/partial transfer acquired evidence")
		} else if result.err != nil && !errors.Is(err, result.err) {
			t.Fatal("syscall error hidden")
		}
	}
	if err := transportFixtureSend(func([]byte, []byte) (int, int, error) { return len(payload), len(rights), nil }, payload, rights); err != nil {
		t.Fatal(err)
	}
	if transportFixtureSend(func([]byte, []byte) (int, int, error) { return 0, 0, nil }, nil, nil) == nil {
		t.Fatal("empty transfer masquerades as request evidence")
	}
	if err := transportFixtureSend(func([]byte, []byte) (int, int, error) { return len(payload), 0, nil }, payload, nil); err != nil {
		t.Fatal(err)
	}
}
