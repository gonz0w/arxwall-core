//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfhelper

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func run(ctx context.Context, config Config) error {
	if os.Geteuid() != 0 || runtime.GOARCH != "amd64" {
		return ErrStartup
	}
	release, err := syscall.Sysctl("kern.osrelease")
	if err != nil || release != "7.9" {
		return ErrStartup
	}
	var limits syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limits); err != nil || limits.Max > 128 {
		return ErrStartup
	}
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &limits); err != nil || limits.Max != 0 {
		return ErrStartup
	}
	if err := secureParent(filepath.Dir(config.SocketPath), config.CallerGID); err != nil {
		return err
	}
	if _, err := os.Lstat(config.SocketPath); !os.IsNotExist(err) {
		return ErrStartup
	}
	reader, err := openbsd.OpenPF()
	if err != nil {
		return err
	}
	defer reader.Close()
	syscall.Umask(0077)
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: config.SocketPath, Net: "unixpacket"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(false)
	defer listener.Close()
	if err := os.Chown(config.SocketPath, 0, int(config.CallerGID)); err != nil {
		return err
	}
	if err := os.Chmod(config.SocketPath, 0660); err != nil {
		return err
	}
	raw, err := listener.SyscallConn()
	if err != nil {
		return err
	}
	var nativeErr error
	if err := raw.Control(func(fd uintptr) { nativeErr = syscall.Listen(int(fd), 8) }); err != nil {
		return err
	}
	if nativeErr != nil {
		return nativeErr
	}
	if err := openbsd.DropPrivileges(config.WorkerUID, config.WorkerGID); err != nil {
		return err
	}
	// An empty permission entry activates a filesystem view with no accessible
	// paths. All required descriptors already exist; no path can be reopened.
	if err := openbsd.Unveil("/dev/pf", ""); err != nil {
		return err
	}
	if err := openbsd.LockUnveil(); err != nil {
		return err
	}
	if err := openbsd.Pledge("stdio unix recvfd pf", nil); err != nil {
		return err
	}
	return newServer(config.CallerUID, reader).serve(ctx, listener)
}

func secureParent(parent string, group uint32) error {
	for path := parent; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return ErrStartup
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return ErrStartup
		}
		if path == parent {
			if info.Mode().Perm() != 0710 || stat.Gid != group {
				return ErrStartup
			}
		} else if info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return ErrStartup
		}
		if path == "/" {
			break
		}
	}
	return nil
}
