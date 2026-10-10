// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

import (
	"errors"
	"sync"
)

var (
	ErrSupervisionUsed = errors.New("PF rule supervision already attempted")
	ErrWorkerTimeout   = errors.New("PF rule worker deadline exceeded")
	ErrWorkerLimit     = errors.New("PF rule worker output limit exceeded")
	ErrWorkerExit      = errors.New("PF rule worker did not complete successfully")
)

var supervisionEntry struct {
	sync.Mutex
	used bool
}

// SuperviseOneShot runs only in the fixed, pre-runtime prepared process. It
// accepts no caller inputs and can be attempted once. Every error requires
// immediate process exit; never embed it in Core, HTTP or a replacement loop.
func SuperviseOneShot() ([]byte, error) {
	supervisionEntry.Lock()
	if supervisionEntry.used {
		supervisionEntry.Unlock()
		return nil, ErrSupervisionUsed
	}
	supervisionEntry.used = true
	supervisionEntry.Unlock()
	return nativeSupervise()
}

type supervisionBoundary interface {
	prepare() error
	worker() ([]byte, error)
	close() error
	seal() error
}

func supervise(boundary supervisionBoundary) ([]byte, error) {
	if err := boundary.prepare(); err != nil {
		return nil, errors.Join(err, boundary.close())
	}
	data, workerErr := boundary.worker()
	closeErr := boundary.close()
	if err := errors.Join(workerErr, closeErr); err != nil {
		return nil, err
	}
	if err := boundary.seal(); err != nil {
		return nil, err
	}
	if _, err := Decode(data); err != nil {
		return nil, err
	}
	return data, nil
}
