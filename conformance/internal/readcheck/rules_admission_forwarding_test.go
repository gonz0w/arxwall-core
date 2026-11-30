// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"io"
	"strings"
	"syscall"
	"testing"
)

func TestAdmissionForwardingRequiresNativeDisposableAuthority(t *testing.T) {
	if RunRulesAdmissionForwarding(context.Background(), RuleConfig{}, strings.NewReader("kill\nrestart\nstop\n"), io.Discard) == nil {
		t.Fatal("unqualified controller ran")
	}
	if RunRulesAdmissionProbe(context.Background(), io.Discard) == nil {
		t.Fatal("unqualified admission client ran")
	}
}
func TestAdmissionOwnershipRefusesWrongParentExtraEntryAndWorker(t *testing.T) {
	base := "1 0 0 0 init\n10 2 0 0 listener\n20 2 65534 65534 arxwall-core\n"
	entry := "11 10 0 0 arxwall-rule-r\n"
	if pid, ok := admissionEntry([]byte(base+entry), 10, 0); !ok || pid != 11 {
		t.Fatal("owned entry refused")
	}
	if pid, ok := admissionEntry([]byte(base+"11 1 0 0 arxwall-rule-r\n"), 0, 11); !ok || pid != 11 {
		t.Fatal("known orphan refused")
	}
	if pid, ok := admissionEntry([]byte(base), 0, 0); !ok || pid != 0 {
		t.Fatal("empty reconciled inventory refused")
	}
	for _, extra := range []string{
		"12 11 32765 32765 worker\n", "12 1 0 0 worker\n", "12 1 32765 0 other\n", "12 1 0 32765 other\n",
		"12 10 0 0 arxwall-rule-r\n", "12 10 0 0 unknown\n", "11 10 0 0 arxwall-rule-r\n",
		"12 1 0 0 arxwall-rule-r\n", "12 1 0 0 unknown extra\n", "012 1 0 0 unknown\n", "12 -1 0 0 unknown\n",
	} {
		if _, ok := admissionEntry([]byte(base+entry+extra), 10, 11); ok {
			t.Fatalf("unsafe inventory accepted %q", extra)
		}
	}
	for _, row := range []string{"11 1 0 0 arxwall-rule-r\n", "11 10 65534 0 arxwall-rule-r\n", "11 10 0 65534 arxwall-rule-r\n", "12 10 0 0 arxwall-rule-r\n"} {
		if _, ok := admissionEntry([]byte(base+row), 10, 11); ok {
			t.Fatal("identity/lineage substitution accepted")
		}
	}
	if _, ok := admissionEntry([]byte(base+entry), 0, 11); ok {
		t.Fatal("unreconciled lineage called orphan")
	}
	for _, bad := range []string{"", strings.Repeat("x", (2<<20)+1), "garbage"} {
		if _, ok := admissionEntry([]byte(bad), 0, 0); ok {
			t.Fatal("unknown inventory accepted")
		}
	}
}
func TestAdmissionDescriptorProfileHasNoPFOrOutsideHandles(t *testing.T) {
	good := "USER CMD PID FD MOUNT INUM MODE\nroot entry 11 text / 1 r\nroot entry 11 wd / 1 r\nroot entry 11 root / 1 r\nroot entry 11 0 / 2 r\nroot entry 11 1 / 2 w\nroot entry 11 2 / 2 w\nroot entry 11 3* unix stream\n"
	if !admissionDescriptors([]byte(good)) {
		t.Fatal("pre-admission descriptors refused")
	}
	for _, bad := range []string{
		good + "root entry 11 4 /dev/pf 4 r\n", good + "root entry 11 4 / 4 r\n", good + "root entry 11 0 / 2 r\n",
		strings.Replace(good, "3* unix stream", "3* unix dgram", 1), strings.Replace(good, "3* unix stream", "3 / 4 r", 1),
		strings.Replace(good, "3* unix stream\n", "", 1), strings.Replace(good, " FD ", " unknown ", 1), good + "short\n",
	} {
		if admissionDescriptors([]byte(bad)) {
			t.Fatal("unexpected native capability accepted")
		}
	}
}
func TestAdmissionJournalRejectsUnknownOwnershipAndState(t *testing.T) {
	good := syscall.Stat_t{Mode: syscall.S_IFREG | 0600, Uid: 0, Gid: 0, Nlink: 1, Size: 1}
	if !admissionJournalShape(&good) {
		t.Fatal("known journal refused")
	}
	if admissionJournalShape(nil) {
		t.Fatal("unknown journal accepted")
	}
	for _, change := range []func(*syscall.Stat_t){
		func(v *syscall.Stat_t) { v.Mode = syscall.S_IFLNK | 0600 }, func(v *syscall.Stat_t) { v.Mode = syscall.S_IFREG | 0660 },
		func(v *syscall.Stat_t) { v.Mode = syscall.S_IFREG | 04600 }, func(v *syscall.Stat_t) { v.Uid = 65534 }, func(v *syscall.Stat_t) { v.Gid = 65534 },
		func(v *syscall.Stat_t) { v.Nlink = 2 }, func(v *syscall.Stat_t) { v.Size = 0 }, func(v *syscall.Stat_t) { v.Size = 2 },
	} {
		value := good
		change(&value)
		if admissionJournalShape(&value) {
			t.Fatal("unsafe marker metadata accepted")
		}
	}
}
func TestAdmissionProbeOutputRequiresExactZeroFactCompletion(t *testing.T) {
	for _, data := range []string{admissionConnected, admissionConnected + admissionClosed + "extra", "unknown\n", admissionConnected + "facts\n"} {
		out := &admissionOutput{ready: make(chan struct{})}
		_, _ = out.Write([]byte(data))
		if out.complete() {
			t.Fatal("partial/fact-bearing completion accepted")
		}
	}
	out := &admissionOutput{ready: make(chan struct{})}
	for _, part := range []string{"admission con", "nected\n", admissionClosed} {
		if _, e := out.Write([]byte(part)); e != nil {
			t.Fatal(e)
		}
	}
	select {
	case <-out.ready:
	default:
		t.Fatal("owned connection not acknowledged")
	}
	if !out.complete() {
		t.Fatal("exact EOF acknowledgement refused")
	}
	if _, e := out.Write([]byte(strings.Repeat("x", 129))); e == nil {
		t.Fatal("oversized output accepted")
	}
}
