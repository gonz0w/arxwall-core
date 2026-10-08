// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errMalformed = errors.New("unrecognized native inventory output")
var errUnsupported = errors.New("unsupported native inventory profile")
var errLimit = errors.New("native inventory limit exceeded")

func lines(data []byte) ([]string, error) {
	if len(data) > maxOutput || bytes.Count(data, []byte{'\n'}) > maxLines {
		return nil, errLimit
	}
	if len(data) == 0 || data[len(data)-1] != '\n' || !utf8.Valid(data) {
		return nil, errMalformed
	}
	for _, b := range data {
		if b == 127 || b < 32 && b != '\n' && b != '\t' {
			return nil, errMalformed
		}
	}
	result := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for _, line := range result {
		if len(line) > maxLine {
			return nil, errLimit
		}
	}
	return result, nil
}
func unsigned(s string, bits int) (uint64, error) {
	if s == "" {
		return 0, errMalformed
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errMalformed
		}
	}
	n, err := strconv.ParseUint(s, 10, bits)
	if err != nil {
		return 0, errMalformed
	}
	return n, nil
}
func name(s string) bool {
	if len(s) == 0 || len(s) > 15 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}
func parseOS(data []byte) (OS, error) {
	ls, err := lines(data)
	if err != nil {
		return OS{}, err
	}
	if len(ls) != 3 {
		return OS{}, errMalformed
	}
	keys := []string{"kern.ostype=", "kern.osrelease=", "hw.machine="}
	values := make([]string, 3)
	for i, key := range keys {
		if !strings.HasPrefix(ls[i], key) {
			return OS{}, errMalformed
		}
		values[i] = strings.TrimPrefix(ls[i], key)
	}
	if values[0] != "OpenBSD" || values[1] != "7.9" || values[2] != "amd64" {
		return OS{}, errUnsupported
	}
	return OS{values[0], values[1], values[2]}, nil
}

func parseInterfaces(data []byte) ([]Interface, error) {
	ls, err := lines(data)
	if err != nil {
		return nil, err
	}
	result := make([]Interface, 0)
	seen := make(map[string]bool)
	indexes := make(map[uint32]bool)
	addressCount := 0
	for _, line := range ls {
		if line == "" {
			return nil, errMalformed
		}
		if line[0] != '\t' && line[0] != ' ' {
			f := strings.Fields(line)
			if len(f) < 2 || !strings.HasSuffix(f[0], ":") || !strings.HasPrefix(f[1], "flags=") {
				return nil, errMalformed
			}
			n := strings.TrimSuffix(f[0], ":")
			if !name(n) || seen[n] {
				return nil, errMalformed
			}
			seen[n] = true
			flagPart := strings.TrimPrefix(f[1], "flags=")
			open := strings.IndexByte(flagPart, '<')
			if open < 1 || !strings.HasSuffix(flagPart, ">") {
				return nil, errMalformed
			}
			flags, e := strconv.ParseUint(flagPart[:open], 16, 32)
			if e != nil {
				return nil, errMalformed
			}
			item := Interface{Name: n, Flags: uint32(flags), Addresses: make([]Address, 0)}
			for i := 2; i < len(f); i += 2 {
				if i+1 >= len(f) {
					return nil, errMalformed
				}
				v, e := unsigned(f[i+1], 32)
				if e != nil {
					return nil, e
				}
				switch f[i] {
				case "mtu":
					if item.MTU != nil {
						return nil, errMalformed
					}
					m := uint32(v)
					item.MTU = &m
				case "rdomain":
					item.RoutingDomain = uint32(v)
				default:
					return nil, errMalformed
				}
			}
			if len(result) >= maxInterfaces {
				return nil, errLimit
			}
			result = append(result, item)
			continue
		}
		if len(result) == 0 {
			return nil, errMalformed
		}
		item := &result[len(result)-1]
		f := strings.Fields(line)
		if len(f) == 0 {
			return nil, errMalformed
		}
		switch f[0] {
		case "index":
			if len(f) < 2 || item.Index != 0 {
				return nil, errMalformed
			}
			v, e := unsigned(f[1], 32)
			if e != nil || v == 0 {
				return nil, errMalformed
			}
			item.Index = uint32(v)
			if indexes[item.Index] {
				return nil, errMalformed
			}
			indexes[item.Index] = true
		case "inet", "inet6":
			if len(f) < 4 {
				return nil, errMalformed
			}
			ip, e := netip.ParseAddr(f[1])
			if e != nil {
				return nil, errMalformed
			}
			key := "prefixlen"
			bits := 128
			if f[0] == "inet" {
				key = "netmask"
				bits = 32
				if !ip.Is4() {
					return nil, errMalformed
				}
			} else if !ip.Is6() || ip.Is4In6() {
				return nil, errMalformed
			}
			pos := -1
			for i := 2; i < len(f); i++ {
				if f[i] == key {
					if pos != -1 {
						return nil, errMalformed
					}
					pos = i
				}
			}
			if pos < 0 || pos+1 >= len(f) {
				return nil, errMalformed
			}
			prefix := 0
			if bits == 32 {
				if len(f[pos+1]) != 10 || !strings.HasPrefix(f[pos+1], "0x") {
					return nil, errMalformed
				}
				v, e := strconv.ParseUint(f[pos+1][2:], 16, 32)
				if e != nil {
					return nil, errMalformed
				}
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], uint32(v))
				ones, total := net.IPMask(b[:]).Size()
				if total != 32 {
					return nil, errMalformed
				}
				prefix = ones
			} else {
				v, e := unsigned(f[pos+1], 8)
				if e != nil || v > 128 {
					return nil, errMalformed
				}
				prefix = int(v)
			}
			if ip.Zone() != "" && !name(ip.Zone()) {
				return nil, errMalformed
			}
			a := Address{ip.String(), uint8(prefix)}
			for _, old := range item.Addresses {
				if old.IP == a.IP {
					return nil, errMalformed
				}
			}
			if addressCount >= maxAddresses {
				return nil, errLimit
			}
			addressCount++
			item.Addresses = append(item.Addresses, a)
		default:
			// Selected facts only: descriptions, media, groups, VLAN/CARP/bridge
			// details and other non-IP families are not interpreted or returned.
		}
	}
	if len(result) == 0 {
		return nil, errMalformed
	}
	for _, item := range result {
		if item.Index == 0 {
			return nil, errMalformed
		}
	}
	return result, nil
}

func parseCounters(data []byte) ([]Counter, error) {
	ls, err := lines(data)
	if err != nil {
		return nil, err
	}
	if strings.Join(strings.Fields(ls[0]), " ") != "Name Mtu Network Address Ibytes Obytes" {
		return nil, errMalformed
	}
	result := make([]Counter, 0)
	seen := make(map[string]bool)
	for _, line := range ls[1:] {
		f := strings.Fields(line)
		if len(f) < 5 || len(f) > 6 {
			return nil, errMalformed
		}
		n := strings.TrimSuffix(f[0], "*")
		if !name(n) {
			return nil, errMalformed
		}
		mtu, e := unsigned(f[1], 32)
		if e != nil {
			return nil, e
		}
		in, e := unsigned(f[len(f)-2], 64)
		if e != nil {
			return nil, e
		}
		out, e := unsigned(f[len(f)-1], 64)
		if e != nil {
			return nil, e
		}
		if f[2] != "<Link>" {
			if !seen[n] {
				return nil, errMalformed
			}
			continue
		} // Never sum repeated address rows.
		if seen[n] {
			return nil, errMalformed
		}
		seen[n] = true
		if len(result) >= maxInterfaces {
			return nil, errLimit
		}
		result = append(result, Counter{n, uint32(mtu), in, out})
	}
	if len(result) == 0 {
		return nil, errMalformed
	}
	return result, nil
}

func numericIP(s string, family int, short bool) (netip.Addr, error) {
	if family == 4 && short {
		parts := strings.Split(s, ".")
		if len(parts) > 4 {
			return netip.Addr{}, errMalformed
		}
		for _, p := range parts {
			if _, e := unsigned(p, 8); e != nil {
				return netip.Addr{}, errMalformed
			}
		}
		for len(parts) < 4 {
			parts = append(parts, "0")
		}
		s = strings.Join(parts, ".")
	}
	ip, e := netip.ParseAddr(s)
	if e != nil || family == 4 && !ip.Is4() || family == 6 && !ip.Is6() {
		return netip.Addr{}, errMalformed
	}
	if ip.Zone() != "" && !name(ip.Zone()) {
		return netip.Addr{}, errMalformed
	}
	return ip, nil
}
func destination(s string, family int) (string, string, error) {
	bits := 128
	if family == 4 {
		bits = 32
	}
	if s == "default" {
		if family == 4 {
			return "0.0.0.0/0", "", nil
		}
		return "::/0", "", nil
	}
	parts := strings.Split(s, "/")
	if len(parts) > 2 {
		return "", "", errMalformed
	}
	ip, e := numericIP(parts[0], family, len(parts) == 2)
	if e != nil {
		return "", "", e
	}
	prefix := bits
	if len(parts) == 2 {
		v, e := unsigned(parts[1], 8)
		if e != nil || v > uint64(bits) {
			return "", "", errMalformed
		}
		prefix = int(v)
	}
	zone := ip.Zone()
	p := netip.PrefixFrom(ip.WithZone(""), prefix)
	if p != p.Masked() {
		return "", "", errMalformed
	}
	return p.String(), zone, nil
}
func parseRoutes(data []byte, family int) ([]Route, error) {
	if family != 4 && family != 6 {
		return nil, errMalformed
	}
	ls, err := lines(data)
	if err != nil {
		return nil, err
	}
	if ls[0] != "Routing tables" {
		return nil, errMalformed
	}
	result := make([]Route, 0)
	section := false
	header := false
	want := "Internet:"
	if family == 6 {
		want = "Internet6:"
	}
	for _, line := range ls[1:] {
		if line == "" {
			continue
		}
		if line == want {
			if section {
				return nil, errMalformed
			}
			section = true
			continue
		}
		if !section {
			return nil, errMalformed
		}
		f := strings.Fields(line)
		if !header {
			if strings.Join(f, " ") != "Destination Gateway Flags Refs Use Mtu Prio Iface" {
				return nil, errMalformed
			}
			header = true
			continue
		}
		if len(f) != 8 {
			return nil, errMalformed
		}
		dest, zone, e := destination(f[0], family)
		if e != nil {
			return nil, e
		}
		gateway := f[1]
		if strings.HasPrefix(gateway, "link#") {
			v, e := unsigned(strings.TrimPrefix(gateway, "link#"), 32)
			if e != nil || v == 0 {
				return nil, errMalformed
			}
		} else if mac, e := net.ParseMAC(gateway); e == nil {
			if len(mac) != 6 {
				return nil, errMalformed
			}
		} else {
			ip, e := netip.ParseAddr(gateway)
			if e != nil || ip.Zone() != "" && !name(ip.Zone()) {
				return nil, errMalformed
			}
		}
		if len(f[2]) == 0 || len(f[2]) > 24 {
			return nil, errMalformed
		}
		for _, c := range f[2] {
			if !strings.ContainsRune("UGHRDMCLSB321chPTlFbnm", c) {
				return nil, errMalformed
			}
		}
		refs, e := unsigned(f[3], 64)
		if e != nil {
			return nil, e
		}
		uses, e := unsigned(f[4], 64)
		if e != nil {
			return nil, e
		}
		var mtu *uint32
		var locked *bool
		if strings.HasSuffix(f[5], "L") {
			reported := true
			locked = &reported
		}
		if f[5] != "-" {
			v, e := unsigned(strings.TrimSuffix(f[5], "L"), 32)
			if e != nil || v == 0 {
				return nil, errMalformed
			}
			m := uint32(v)
			mtu = &m
		}
		prio, e := unsigned(f[6], 8)
		if e != nil || !name(f[7]) {
			return nil, errMalformed
		}
		if len(result) >= maxRoutes {
			return nil, errLimit
		}
		result = append(result, Route{dest, zone, gateway, f[2], refs, uses, mtu, locked, uint8(prio), f[7]})
	}
	// A genuinely empty selected table is rendered as the title alone.
	if section && !header {
		return nil, errMalformed
	}
	return result, nil
}
