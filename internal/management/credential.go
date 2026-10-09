// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var ErrCredential = errors.New("management credential unavailable or insecure")

// Credential contains only a verifier, never a printable bootstrap secret.
// A new process reloads the same owner-only credential; browser sessions are
// separate Console state. Operators revoke this authority by replacing the file
// while Core is stopped, then restarting Core and its backend clients.
type Credential struct {
	verifier [32]byte
	valid    bool
}

const credentialFile = "management.token"

func privateRoot(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) {
		return nil, ErrCredential
	}
	before, err := os.Lstat(directory)
	if err != nil || !before.IsDir() || before.Mode().Perm() != 0o700 {
		return nil, ErrCredential
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrCredential
	}
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(before, info) || !owned(info) {
		root.Close()
		return nil, ErrCredential
	}
	return root, nil
}
func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

// CreateCredential exclusively creates management.token in an existing private
// 0700 owner directory. It never overwrites a file, follows a final symlink, or
// returns/logs the secret. Partial writes are removed before returning failure.
func CreateCredential(directory string) (Credential, error) {
	root, err := privateRoot(directory)
	if err != nil {
		return Credential{}, err
	}
	defer root.Close()
	var bytes [32]byte
	if _, err = rand.Read(bytes[:]); err != nil {
		return Credential{}, ErrCredential
	}
	token := base64.RawURLEncoding.EncodeToString(bytes[:])
	f, err := root.OpenFile(credentialFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return Credential{}, ErrCredential
	}
	ok := false
	defer func() {
		if !ok {
			root.Remove(credentialFile)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		f.Close()
		return Credential{}, ErrCredential
	}
	_, writeErr := io.WriteString(f, token+"\n")
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return Credential{}, ErrCredential
	}
	ok = true
	return Credential{verifier: sha256.Sum256([]byte(token)), valid: true}, nil
}

func LoadCredential(directory string) (Credential, error) {
	token, err := loadToken(directory)
	if err != nil {
		return Credential{}, err
	}
	return Credential{verifier: sha256.Sum256([]byte(token)), valid: true}, nil
}

// loadToken is shared by the verifier and backend client. Neither accepts a
// credential from arguments, environment variables or a weaker file reader.
func loadToken(directory string) (string, error) {
	root, err := privateRoot(directory)
	if err != nil {
		return "", err
	}
	defer root.Close()
	// os.Root may resolve an in-directory symlink before opening. Validate the
	// final entry without following it and bind the descriptor to that inode;
	// O_NOFOLLOW alone does not establish this invariant through os.Root.
	before, err := root.Lstat(credentialFile)
	if err != nil || !before.Mode().IsRegular() {
		return "", ErrCredential
	}
	f, err := root.OpenFile(credentialFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", ErrCredential
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", ErrCredential
	}
	stat, statOK := info.Sys().(*syscall.Stat_t)
	if !os.SameFile(before, info) || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !owned(info) || !statOK || stat.Nlink != 1 || info.Size() != 44 {
		return "", ErrCredential
	}
	data, err := io.ReadAll(io.LimitReader(f, 45))
	if err != nil || len(data) != 44 || data[43] != '\n' || !validToken(string(data[:43])) {
		return "", ErrCredential
	}
	return string(data[:43]), nil
}
func validToken(token string) bool {
	if len(token) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == token
}
func (c Credential) accepts(token string) bool {
	if !c.valid || !validToken(token) {
		return false
	}
	hash := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(hash[:], c.verifier[:]) == 1
}
