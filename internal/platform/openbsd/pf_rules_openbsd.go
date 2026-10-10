//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

/*
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <errno.h>
#include <string.h>

_Static_assert(PF_RULE_LABEL_SIZE == 64, "review changed PF label ABI");

// Only sanitized counter fields cross the C boundary. No raw rule/address,
// anchor, action, path, ioctl selector or flags are accepted from callers.
struct arx_pf_counter {
	unsigned int number;
	char label[PF_RULE_LABEL_SIZE];
	unsigned long long evaluations, packets_in, bytes_in, packets_out, bytes_out, states;
};
static int arx_pf_rules_begin(int fd, unsigned int *ticket, unsigned int *count) {
	struct pfioc_rule pr;
	memset(&pr, 0, sizeof(pr));
	if (ioctl(fd, DIOCGETRULES, &pr) == -1) return errno;
	*ticket = pr.ticket;
	*count = pr.nr;
	return 0;
}
static int arx_pf_rules_next(int fd, unsigned int ticket, struct arx_pf_counter *out, int *done) {
	struct pfioc_rule pr;
	memset(&pr, 0, sizeof(pr));
	memset(out, 0, sizeof(*out));
	pr.ticket = ticket;
	// action stays zero, so counters are never cleared. The kernel advances its
	// ticket cursor; native rule numbers may contain holes after expired rules.
	if (ioctl(fd, DIOCGETRULE, &pr) == -1) {
		if (errno == ENOENT) { *done = 1; return 0; }
		return errno;
	}
	if (memchr(pr.rule.label, '\0', sizeof(pr.rule.label)) == NULL) return EILSEQ;
	out->number = pr.nr;
	memcpy(out->label, pr.rule.label, sizeof(out->label));
	out->evaluations = pr.rule.evaluations;
	out->packets_in = pr.rule.packets[0];
	out->bytes_in = pr.rule.bytes[0];
	out->packets_out = pr.rule.packets[1];
	out->bytes_out = pr.rule.bytes[1];
	out->states = pr.rule.states_tot;
	return 0;
}
static int arx_pf_rules_end(int fd, unsigned int ticket) {
	u_int32_t value = ticket;
	return ioctl(fd, DIOCXEND, &value) == -1 ? errno : 0;
}
*/
import "C"

import "syscall"

type nativePFRulesSession struct {
	fd     int
	ticket C.uint
}

func (s *nativePFRulesSession) begin() (uint32, error) {
	var count C.uint
	err := nativeError(C.arx_pf_rules_begin(C.int(s.fd), &s.ticket, &count))
	return uint32(count), err
}
func (s *nativePFRulesSession) next() (PFRuleCounter, bool, error) {
	var row C.struct_arx_pf_counter
	var done C.int
	err := nativeError(C.arx_pf_rules_next(C.int(s.fd), s.ticket, &row, &done))
	if err == syscall.EILSEQ {
		err = ErrPFMalformed
	}
	if err != nil || done != 0 {
		return PFRuleCounter{}, done != 0, err
	}
	return PFRuleCounter{Number: uint32(row.number), Label: C.GoString(&row.label[0]),
		Evaluations: uint64(row.evaluations), PacketsIn: uint64(row.packets_in), BytesIn: uint64(row.bytes_in),
		PacketsOut: uint64(row.packets_out), BytesOut: uint64(row.bytes_out), StateCreations: uint64(row.states)}, false, nil
}
func (s *nativePFRulesSession) end() error {
	return nativeError(C.arx_pf_rules_end(C.int(s.fd), s.ticket))
}
func readPFRules(fd int) (PFRules, error, bool) {
	if fd < 0 || fd > 1<<31-1 {
		return PFRules{}, ErrInvalidInput, false
	}
	return collectPFRules(&nativePFRulesSession{fd: fd})
}
