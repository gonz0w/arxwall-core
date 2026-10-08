// SPDX-License-Identifier: BSD-3-Clause
//go:build !cgo || (!openbsd && !darwin && !linux)

package inventory

import (
	"context"
	"testing"
	"time"
)

func TestUnavailableWaitCannotLaunchARead(t *testing.T) {
	r := execute(context.Background(), osRead, time.Second, 128)
	if r.status != Unsupported || r.stdout != nil {
		t.Fatal("unsupported cleanup primitive allowed a read", r)
	}
	if nativeProfile() != Unsupported {
		t.Fatal("native profile accepts unavailable wait primitive")
	}
}
