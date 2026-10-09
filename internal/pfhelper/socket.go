// SPDX-License-Identifier: BSD-3-Clause
package pfhelper

import (
	"os"
	"path/filepath"
	"syscall"
)

// Parent ownership protects pathname lookup against unprivileged replacement.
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
