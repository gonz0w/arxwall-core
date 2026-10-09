// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialInDirectorySymlinksAreRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateCredential(dir); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, credentialFile)
	saved := filepath.Join(dir, "saved")
	if err := os.Rename(file, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("saved", file); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("in-directory symlink accepted by verifier")
	}
	if _, err := NewClient(dir, "127.0.0.1:8181", ""); !errors.Is(err, ErrCredential) {
		t.Fatal("in-directory symlink accepted by backend client")
	}
	if _, err := CreateCredential(dir); !errors.Is(err, ErrCredential) {
		t.Fatal("existing symlink replaced")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, file); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredential(dir); err != nil {
		t.Fatal("regular credential no longer accepted")
	}
}
