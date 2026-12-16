// SPDX-License-Identifier: BSD-3-Clause
// Package privatefile validates local credentials without printing their contents.
package privatefile

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var ErrPrivate = errors.New("credential unavailable or insecure")

func Canonical(token string) bool {
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return len(token) == 43 && err == nil && len(data) == 32 && base64.RawURLEncoding.EncodeToString(data) == token
}
func Random() (string, error) {
	var data [32]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", ErrPrivate
	}
	return base64.RawURLEncoding.EncodeToString(data[:]), nil
}
func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}
func root(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) {
		return nil, ErrPrivate
	}
	before, err := os.Lstat(directory)
	if err != nil || !before.IsDir() || before.Mode().Perm() != 0o700 {
		return nil, ErrPrivate
	}
	r, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrPrivate
	}
	after, err := r.Stat(".")
	if err != nil || !os.SameFile(before, after) || !owned(after) {
		r.Close()
		return nil, ErrPrivate
	}
	return r, nil
}
func allowed(name string) bool {
	return name == "console.token" || name == "management.token" || name == "changes.token" || name == "operator.token"
}
func Load(directory, name string) (string, error) {
	if !allowed(name) {
		return "", ErrPrivate
	}
	r, err := root(directory)
	if err != nil {
		return "", err
	}
	defer r.Close()
	before, err := r.Lstat(name)
	if err != nil || !before.Mode().IsRegular() {
		return "", ErrPrivate
	}
	f, err := r.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", ErrPrivate
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", ErrPrivate
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !owned(info) || stat.Nlink != 1 || info.Size() != 44 {
		return "", ErrPrivate
	}
	data, err := io.ReadAll(io.LimitReader(f, 45))
	if err != nil || len(data) != 44 || data[43] != '\n' || !Canonical(string(data[:43])) {
		return "", ErrPrivate
	}
	return string(data[:43]), nil
}

// Create only creates separate browser authority, never Core authority.
func Create(directory string) error         { return create(directory, "console.token") }
func CreateOperator(directory string) error { return create(directory, "operator.token") }
func create(directory, name string) error {
	r, err := root(directory)
	if err != nil {
		return err
	}
	defer r.Close()
	token, err := Random()
	if err != nil {
		return err
	}
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return ErrPrivate
	}
	ok := false
	defer func() {
		if !ok {
			r.Remove(name)
		}
	}()
	if f.Chmod(0o600) != nil {
		f.Close()
		return ErrPrivate
	}
	_, writeErr := io.WriteString(f, token+"\n")
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrPrivate
	}
	ok = true
	return nil
}
