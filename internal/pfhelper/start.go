// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
)

type Config struct {
	SocketPath string
	CallerUID  uint32
	CallerGID  uint32
	WorkerUID  uint32
	WorkerGID  uint32
}

var ErrStartup = errors.New("helper startup refused")

// Run is for a dedicated disposable process, launched with clean environment,
// inherited descriptors closed and hard limits installed before Go starts.
// It permanently drops privilege and confines the process; errors require exit.
// Operator-owned socket setup/teardown is explicit. No service is installed.
func Run(ctx context.Context, config Config) error {
	if !filepath.IsAbs(config.SocketPath) || filepath.Clean(config.SocketPath) != config.SocketPath || strings.ContainsRune(config.SocketPath, 0) || len(config.SocketPath) > 100 {
		return ErrStartup
	}
	for _, id := range []uint32{config.CallerUID, config.CallerGID, config.WorkerUID, config.WorkerGID} {
		if id == 0 || id > 1<<31-1 {
			return ErrStartup
		}
	}
	if config.CallerUID == config.WorkerUID || config.CallerGID == config.WorkerGID {
		return ErrStartup
	}
	return run(ctx, config)
}
