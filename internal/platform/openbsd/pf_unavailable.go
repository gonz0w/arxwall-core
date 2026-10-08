//go:build !openbsd || !cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

func openPF() (*PFReader, error)          { return nil, ErrUnavailable }
func readPFStatus(int) (PFStatus, error)  { return PFStatus{}, ErrUnavailable }
func closePF(int) error                   { return ErrUnavailable }
func dropPrivileges(uint32, uint32) error { return ErrUnavailable }
