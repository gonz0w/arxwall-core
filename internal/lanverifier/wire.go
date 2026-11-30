// SPDX-License-Identifier: BSD-3-Clause
// Package lanverifier is the fixed independent confirmation leaf. Its private
// bytes and HTTP dispositions cannot supply guardian or transport authority.
package lanverifier

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/gonz0w/arxwall-core/internal/adminverifier"
)

const bootstrapSize = 528
const display byte = 1
const authenticatedConfirm byte = 2
const denied byte = 3

var ErrUnavailable = errors.New("LAN confirmation unavailable")

type bootstrap struct {
	nonce, epoch, job, request, revision, bundle, commit, initial [32]byte
	sequence, deadline, issued, expires                           uint64
	address                                                       netip.Addr
	port                                                          uint16
	verifier                                                      *adminverifier.Verifier
	version                                                       byte
}

func parseBootstrap(raw []byte) (*bootstrap, error) {
	if len(raw) != bootstrapSize || string(raw[:8]) != "ARXVL01\n" {
		return nil, ErrUnavailable
	}
	c := new(bootstrap)
	c.version = 1
	for i, p := range []*[32]byte{&c.nonce, &c.epoch, &c.job, &c.request, &c.revision, &c.bundle, &c.commit, &c.initial} {
		copy(p[:], raw[8+32*i:40+32*i])
		if *p == [32]byte{} {
			return nil, ErrUnavailable
		}
	}
	var profile [64]byte
	copy(profile[:], "openbsd-7.9-routed-static-publish-v1")
	if !bytes.Equal(raw[264:328], profile[:]) {
		return nil, ErrUnavailable
	}
	c.sequence = binary.BigEndian.Uint64(raw[328:336])
	c.deadline = binary.BigEndian.Uint64(raw[336:344])
	c.issued = binary.BigEndian.Uint64(raw[344:352])
	c.expires = binary.BigEndian.Uint64(raw[352:360])
	if c.sequence == 0 || c.sequence == ^uint64(0) || c.issued == 0 || c.issued >= c.deadline || c.expires <= c.issued || c.expires > c.deadline || c.expires-c.issued > 30000000000 {
		return nil, ErrUnavailable
	}
	p := raw[392:424]
	if p[1] != 0 || !bytes.Equal(p[24:], make([]byte, 8)) || binary.BigEndian.Uint32(p[20:24]) == 0 {
		return nil, ErrUnavailable
	}
	c.port = binary.BigEndian.Uint16(p[2:4])
	if c.port == 0 {
		return nil, ErrUnavailable
	}
	if p[0] == 4 {
		if !bytes.Equal(p[8:20], make([]byte, 12)) {
			return nil, ErrUnavailable
		}
		var a [4]byte
		copy(a[:], p[4:8])
		c.address = netip.AddrFrom4(a)
	} else if p[0] == 6 {
		var a [16]byte
		copy(a[:], p[4:20])
		c.address = netip.AddrFrom16(a)
	} else {
		return nil, ErrUnavailable
	}
	if c.address.IsUnspecified() || c.address.IsLoopback() || c.address.IsMulticast() || c.address.IsLinkLocalUnicast() || c.address.Is4In6() || c.address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return nil, ErrUnavailable
	}
	h := sha256.New()
	h.Write([]byte("arxwall-lan-path-v1\n"))
	h.Write(c.bundle[:])
	h.Write(p)
	if subtle.ConstantTimeCompare(h.Sum(nil), raw[360:392]) != 1 {
		return nil, ErrUnavailable
	}
	v, e := adminverifier.Parse(raw[424:], c.epoch, c.initial)
	if e != nil {
		return nil, ErrUnavailable
	}
	c.verifier = v
	return c, nil
}
func (c *bootstrap) authority() string {
	if c.port == 443 {
		if c.address.Is6() {
			return "[" + c.address.String() + "]"
		}
		return c.address.String()
	}
	return net.JoinHostPort(c.address.String(), strconv.Itoa(int(c.port)))
}
func (c *bootstrap) origin() string { return "https://" + c.authority() }
func (c *bootstrap) result(action byte) []byte {
	r := make([]byte, 41)
	copy(r, "ARXVA01\n")
	if c.version == 2 {
		copy(r, "ARXVA02\n")
	}
	copy(r[8:40], c.nonce[:])
	r[40] = action
	return r
}

// V2 is selected only by the actual guardian's versioned private bootstrap.
// Legacy01 parsing and its enrollment==authority-epoch rule stay unchanged.
func parseBootstrapV2(raw []byte) (*bootstrap, error) {
	if len(raw) != bootstrapSize || string(raw[:8]) != "ARXVL02\n" || bytes.Equal(raw[40:72], make([]byte, 32)) {
		return nil, ErrUnavailable
	}
	// Reuse the strict legacy geometry/path checks using the embedded immutable
	// enrollment epoch, then restore the distinct actual current authority DATA.
	var legacy [bootstrapSize]byte
	copy(legacy[:], raw)
	copy(legacy[:8], "ARXVL01\n")
	copy(legacy[40:72], raw[432:464])
	c, e := parseBootstrap(legacy[:])
	clear(legacy[:])
	if e != nil {
		return nil, e
	}
	copy(c.epoch[:], raw[40:72])
	c.version = 2
	return c, nil
}
