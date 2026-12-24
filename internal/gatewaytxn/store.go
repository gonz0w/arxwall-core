// SPDX-License-Identifier: BSD-3-Clause
package gatewaytxn

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

// The commissioning owner supplies an exclusive private root. Only recompiled
// drafts can become runtime inputs. Never adopt live files as a baseline.
type record struct {
	Sequence uint64
	ID       string
	Draft    []byte
}
type journal struct {
	Confirmed record
	Pending   *record
}

const selector = "gateway.json"

func (r record) compile() (gateway.Bundle, error) {
	b, e := gateway.Compile(r.Draft)
	if e != nil || r.ID != b.ID || r.Sequence == 0 {
		return gateway.Bundle{}, ErrRecovery
	}
	return b, nil
}

// lock also excludes a second owner process while mutation is pending.
// Lock the stable directory inode, never the replaceable selector.
func lock(root *os.Root) (*os.File, error) {
	dir, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		dir.Close()
		if errors.Is(e, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, e
	}
	return dir, nil
}

func load(root *os.Root) (journal, error) {
	meta, err := root.Lstat(selector)
	if err != nil || !meta.Mode().IsRegular() {
		return journal{}, ErrRecovery
	}
	f, e := root.Open(selector)
	if e != nil {
		return journal{}, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !os.SameFile(meta, info) || info.Mode().Perm()&0077 != 0 {
		return journal{}, ErrRecovery
	}
	data, e := io.ReadAll(io.LimitReader(f, 4*gateway.Limit))
	var j journal
	if e != nil || json.Unmarshal(data, &j) != nil {
		return journal{}, ErrRecovery
	}
	canonical, e := json.Marshal(j)
	if e != nil || !bytes.Equal(canonical, data) {
		return journal{}, ErrRecovery
	}
	if _, e = j.Confirmed.compile(); e != nil {
		return journal{}, e
	}
	if j.Pending != nil {
		if _, e = j.Pending.compile(); e != nil || j.Pending.Sequence != j.Confirmed.Sequence+1 || j.Pending.ID == j.Confirmed.ID {
			return journal{}, ErrRecovery
		}
	}
	return j, nil
}

// Any failure after rename leaves selection uncertain. The caller must
// reconcile from disk before making another change or reporting success.
func save(root *os.Root, j journal) error {
	data, e := json.Marshal(j)
	if e != nil {
		return e
	}
	dir, e := root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	const staging = "gateway.next"
	if info, err := root.Lstat(staging); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return ErrRecovery
		}
		if err = root.Remove(staging); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, e := root.OpenFile(staging, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	if e = root.Rename(staging, selector); e != nil {
		return e
	}
	return dir.Sync()
}

// Initialize seeds a new, exclusively held fixture from a known baseline.
// Existing or unreadable selectors are never replaced by setup.
func Initialize(root *os.Root, baseline []byte) error {
	guard, e := lock(root)
	if e != nil {
		return e
	}
	defer guard.Close()
	if _, err := root.Lstat(selector); !errors.Is(err, os.ErrNotExist) {
		return ErrRecovery
	}
	b, err := gateway.Compile(baseline)
	if err != nil {
		return err
	}
	return save(root, journal{Confirmed: record{1, b.ID, baseline}})
}
