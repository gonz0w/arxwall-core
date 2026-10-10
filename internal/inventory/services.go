// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"strings"
	"unicode"
)

// This private array cannot be selected or extended by a caller. Return owned
// rows so neither readers nor the cache can change the collection allowlist.
var serviceNames = [...]string{"dhcpd", "dhcpleased", "iked", "nsd", "ntpd", "rad", "relayd", "slaacd", "sshd", "syslogd", "unbound", "unwind"}

func serviceRows() []Service {
	rows := make([]Service, len(serviceNames))
	for i, name := range serviceNames {
		rows[i].Name = name
	}
	return rows
}

// ValidServices rechecks the exact row set, order and aggregate bounds before
// cache ownership. uint64 arithmetic prevents count addition from wrapping.
func ValidServices(rows []Service) bool {
	if len(rows) != len(serviceNames) {
		return false
	}
	var total uint64
	for i, row := range rows {
		if row.Name != serviceNames[i] || row.ObservedProcesses > maxLines ||
			uint64(row.StoppedProcesses)+uint64(row.ZombieProcesses) > uint64(row.ObservedProcesses) {
			return false
		}
		total += uint64(row.ObservedProcesses)
	}
	return total <= maxLines
}

func serviceState(state string) bool {
	if len(state) == 0 || !strings.ContainsRune("DIRSTZ", rune(state[0])) {
		return false
	}
	flags := state[1:]
	if slash := strings.IndexByte(flags, '/'); slash >= 0 {
		cpu := flags[slash+1:]
		if cpu == "" {
			return false
		}
		for _, c := range cpu {
			if c < '0' || c > '9' {
				return false
			}
		}
		flags = flags[:slash]
	}
	for _, c := range flags {
		if !strings.ContainsRune("+<>cEKNpsUuVX", c) {
			return false
		}
	}
	return true
}

func parseServices(data []byte) ([]Service, error) {
	ls, err := lines(data)
	if err != nil {
		return nil, err
	}
	rows := serviceRows()
	for _, line := range ls {
		line = strings.TrimLeft(line, " \t")
		sep := strings.IndexAny(line, " \t")
		if sep < 1 || !serviceState(line[:sep]) {
			return nil, errMalformed
		}
		// ucomm is a remainder, not an argv field or a set of names. Interior
		// spaces/escaped text in unrelated names must not create daemon facts.
		name := strings.Trim(line[sep:], " \t")
		for _, c := range name {
			if c != '\t' && !unicode.IsPrint(c) {
				return nil, errMalformed
			}
		}
		if name == "" {
			return nil, errMalformed
		}
		for i := range rows {
			if rows[i].Name != name {
				continue
			}
			rows[i].ObservedProcesses++
			if line[0] == 'T' {
				rows[i].StoppedProcesses++
			} else if line[0] == 'Z' {
				rows[i].ZombieProcesses++
			}
			break
		}
	}
	return rows, nil
}
