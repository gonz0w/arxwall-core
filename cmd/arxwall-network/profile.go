// SPDX-License-Identifier: BSD-3-Clause
// Command arxwall-network supervises the static profile on commissioned hosts.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/gonz0w/arxwall-core/internal/gateway"
	"github.com/gonz0w/arxwall-core/internal/policy"
)

var errProfile = errors.New("unregistered or incompatible static network")

type registry struct {
	baseline string
	initial  gateway.Bundle
	profiles map[string]gateway.Bundle
}

func profile(raw []byte) (string, gateway.Bundle, error) {
	c, err := policy.ParseCandidate(raw)
	if err != nil {
		return "", gateway.Bundle{}, err
	}
	b, err := c.ManagedGateway()
	if err != nil {
		return "", gateway.Bundle{}, err
	}
	return strings.TrimPrefix(c.Revision(), "sha256:"), b, nil
}

func links(b gateway.Bundle) []gateway.Link {
	return append([]gateway.Link{b.WAN}, b.Internal...)
}

// One lease database survives activation, timeout and reboot. Disallow
// changes to allocation ranges or reservations across this registry.
func allocations(b gateway.Bundle) []string {
	var lines []string
	for line := range strings.SplitSeq(b.DHCPD, "\n") {
		if strings.HasPrefix(line, "  range ") || strings.HasPrefix(line, "host ") {
			lines = append(lines, line)
		}
	}
	return lines
}

func compatible(a, b gateway.Bundle) bool {
	x, y := links(a), links(b)
	if len(x) != 3 || len(y) != 3 || !slices.Equal(allocations(a), allocations(b)) {
		return false
	}
	for i, p := range x {
		q := y[i]
		if p.Name != q.Name || p.IPv6 != q.IPv6 || netip.MustParsePrefix(p.IPv4).Masked() != netip.MustParsePrefix(q.IPv4).Masked() {
			return false
		}
	}
	return true
}

const selectorSize = 160

// Only the exact selection published by the guardian is actionable. While
// preparation holds P but has not switched PF, retain the previous group.
func (r registry) resolve(request, current []byte) (gateway.Bundle, bool, error) {
	if len(request) != selectorSize+32 || len(current) != selectorSize || !bytes.Equal(request[:selectorSize], current) || string(current[:8]) != "ARXCS02\n" || !bytes.ContainsAny(current[80:81], "BPT") {
		return gateway.Bundle{}, false, errProfile
	}
	key := hex.EncodeToString(request[selectorSize:])
	if key == r.baseline && current[80] != 'P' {
		return r.initial, false, nil
	}
	b, ok := r.profiles[key]
	if !ok {
		return gateway.Bundle{}, false, errProfile
	}
	return b, true, nil
}

func preparing(applied, req, sel []byte) bool {
	if len(applied) != selectorSize+32 || !bytes.Equal(applied, req) || len(sel) != selectorSize || sel[80] != 'P' || applied[80] == 'P' || !bytes.Equal(sel[:72], applied[:72]) {
		return false
	}
	n := binary.BigEndian.Uint64(applied[72:80])
	return n != ^uint64(0) && binary.BigEndian.Uint64(sel[72:80]) == n+1
}

// routeAction accepts only the fixed OpenBSD IPv4 table layout. An absent
// default is recoverable after replacing a primary address. Never change
// another interface's route, an unknown next hop or a multipath default.
func (r registry) routeAction(b gateway.Bundle, out string) (string, error) {
	header := false
	hop := ""
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if strings.Join(f, " ") == "Destination Gateway Flags Refs Use Mtu Prio Iface" {
			header = true
			continue
		}
		if f[0] != "default" && f[0] != "0.0.0.0/0" {
			continue
		}
		if !header || hop != "" || len(f) != 8 || f[7] != b.WAN.Name || f[6] != "8" || f[2] != "UGS" {
			return "", errProfile
		}
		hop = f[1]
	}
	if !header {
		return "", errProfile
	}
	if hop == "" {
		return "add", nil
	}
	if hop == b.NextHop {
		return "", nil
	}
	if hop == r.initial.NextHop {
		return "change", nil
	}
	for _, other := range r.profiles {
		if hop == other.NextHop {
			return "change", nil
		}
	}
	return "", errProfile
}
