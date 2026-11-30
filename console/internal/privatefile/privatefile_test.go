// SPDX-License-Identifier: BSD-3-Clause
package privatefile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivateAuthorityAndUnsafeFiles(t *testing.T) {
	directory := t.TempDir()
	if os.Chmod(directory, 0o700) != nil {
		t.Fatal("directory mode")
	}
	if Create(directory) != nil {
		t.Fatal("create")
	}
	token, err := Load(directory, "console.token")
	if err != nil || !Canonical(token) {
		t.Fatal("load")
	}
	if !errors.Is(Create(directory), ErrPrivate) {
		t.Fatal("overwrite")
	}
	file := filepath.Join(directory, "console.token")
	if os.Chmod(file, 0o644) != nil {
		t.Fatal("file mode")
	}
	if _, err := Load(directory, "console.token"); !errors.Is(err, ErrPrivate) {
		t.Fatal("weak file mode")
	}
	os.Chmod(file, 0o600)
	if os.Link(file, filepath.Join(directory, "copy")) != nil {
		t.Fatal("link")
	}
	if _, err := Load(directory, "console.token"); !errors.Is(err, ErrPrivate) {
		t.Fatal("hard link")
	}
	os.Remove(filepath.Join(directory, "copy"))
	if os.Rename(file, filepath.Join(directory, "old")) != nil {
		t.Fatal("rename")
	}
	os.Symlink("old", file)
	if _, err := Load(directory, "console.token"); !errors.Is(err, ErrPrivate) {
		t.Fatal("symlink")
	}
	os.Remove(file)
	if syscall.Mkfifo(file, 0o600) != nil {
		t.Fatal("fifo")
	}
	if _, err := Load(directory, "console.token"); !errors.Is(err, ErrPrivate) {
		t.Fatal("fifo")
	}
	os.Remove(file)
	os.WriteFile(file, []byte(token+"\nextra"), 0o600)
	if _, err := Load(directory, "console.token"); !errors.Is(err, ErrPrivate) {
		t.Fatal("oversized")
	}
	if _, err := Load(directory, "../old"); !errors.Is(err, ErrPrivate) {
		t.Fatal("filename selector")
	}
	if _, err := Load("relative", "console.token"); !errors.Is(err, ErrPrivate) {
		t.Fatal("relative directory")
	}
	os.Chmod(directory, 0o755)
	if _, err := Load(directory, "console.token"); !errors.Is(err, ErrPrivate) {
		t.Fatal("weak directory")
	}
}
