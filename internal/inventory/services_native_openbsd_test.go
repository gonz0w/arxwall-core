// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && cgo

package inventory

import (
	"context"
	"os"
	"testing"
)

func TestNativeServiceFixture(t *testing.T) {
	if os.Getenv("ARXWALL_CONTROLLED_SERVICE_FIXTURE") != "1" {
		t.Skip("requires owned disposable cross-UID T/Z fixture")
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Fatal("collector fixture must be unprivileged")
	}
	s := Collect(context.Background())
	if s.Services.Status != Ready || s.Services.Facts == nil || !ValidServices(*s.Services.Facts) || s.Services.Started.Before(s.IPv6Routes.Completed) {
		t.Fatal("native fixed service read failed")
	}
	row := (*s.Services.Facts)[6]
	if row.Name != "relayd" || row.ObservedProcesses != 4 || row.StoppedProcesses != 1 || row.ZombieProcesses != 1 {
		t.Fatal("native collector differs from kernel-verified fixture")
	}
}
