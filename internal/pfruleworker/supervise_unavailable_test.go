//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"errors"
	"sync"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func TestUnsupportedSupervisionConsumesEntryOnce(t *testing.T) {
	var group sync.WaitGroup
	results := make(chan error, 32)
	for range 32 {
		group.Go(func() {
			data, err := SuperviseOneShot()
			if data != nil {
				t.Error("unsupported supervisor returned facts")
			}
			results <- err
		})
	}
	group.Wait()
	close(results)
	unavailable, refused := 0, 0
	for err := range results {
		switch {
		case errors.Is(err, openbsd.ErrUnavailable):
			unavailable++
		case errors.Is(err, ErrSupervisionUsed):
			refused++
		default:
			t.Fatal("unexpected entry result", err)
		}
	}
	if unavailable != 1 || refused != 31 {
		t.Fatal("entry reused", unavailable, refused)
	}
}
