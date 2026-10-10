//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

import (
	"errors"
	"sync"
	"testing"
)

func TestInheritedPFUnavailableAndConsumedOnce(t *testing.T) {
	var group sync.WaitGroup
	results := make(chan error, 32)
	for range 32 {
		group.Go(func() {
			reader, err := TakeInheritedPFBeforePledge()
			if reader != nil {
				t.Error("unsupported host supplied capability")
			}
			results <- err
		})
	}
	group.Wait()
	close(results)
	unavailable := 0
	for err := range results {
		if errors.Is(err, ErrUnavailable) {
			unavailable++
		} else if !errors.Is(err, ErrInvalidInput) {
			t.Fatal("unexpected handoff outcome", err)
		}
	}
	if unavailable != 1 {
		t.Fatal("startup handoff attempted more than once", unavailable)
	}
}
