//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func TestUnsupportedStartupMakesNoSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "pfh-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "socket")
	config := Config{SocketPath: path, CallerUID: 12345, CallerGID: 12345, WorkerUID: 12346, WorkerGID: 12346}
	if err := Run(context.Background(), config); !errors.Is(err, openbsd.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("unsupported startup wrote socket: %v", err)
	}
}
