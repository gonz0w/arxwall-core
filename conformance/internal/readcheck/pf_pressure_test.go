// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"io"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPFIdleRequiresServerClosureBeforeClientDeadline(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("{\"version\":1,\"status\":\"timeout\"}\n")} {
		if !pfIdleResult(3*time.Second, data, 0, 0, nil) {
			t.Fatal("valid bounded native shape refused")
		}
	}
	if !pfIdleResult(3*time.Second, nil, 0, 0, io.EOF) {
		t.Fatal("server EOF refused")
	}
	for _, elapsed := range []time.Duration{0, time.Second, 5 * time.Second, 6 * time.Second} {
		if pfIdleResult(elapsed, nil, 0, 0, io.EOF) {
			t.Fatal("early or client deadline accepted")
		}
	}
	if pfIdleResult(3*time.Second, nil, 0, 0, os.ErrDeadlineExceeded) {
		t.Fatal("client timeout counted as server closure")
	}
	for _, data := range []string{`{"version":1,"status":"unauthorized"}`, `{"version":1,"status":"timeout","pf":null}`, `{"version":1,"version":1,"status":"timeout"}`, `{"version":1,"status":"ready","pf":{"enabled":true,"state_count":0}}`, `{"version":true,"status":"timeout"}`, "{}", strings.Repeat(" ", 257)} {
		if pfIdleResult(3*time.Second, []byte(data), 0, 0, nil) {
			t.Fatal("false timeout shape accepted")
		}
	}
	for _, flag := range []int{syscall.MSG_TRUNC, syscall.MSG_CTRUNC} {
		if pfIdleResult(3*time.Second, nil, 0, flag, nil) {
			t.Fatal("truncated response accepted")
		}
	}
	if pfIdleResult(3*time.Second, nil, 1, 0, nil) {
		t.Fatal("rights accepted")
	}
}
func TestPFNativeDescriptorTableCountsSlotsAndRejectsFalseBaselines(t *testing.T) {
	header := "USER CMD PID FD DEV INUM MODE R/W SZ|DV\n"
	rows := "32766 helper.test 41 text 0,0 1 0100555 r 1\n32766 helper.test 41 wd 0,0 2 040755 r 1\n32766 helper.test 41 0 0,0 3 020666 rw 1\n32766 helper.test 41 1* pipe 1 rw\n32766 helper.test 41 2* pipe 2 rw\n32766 helper.test 41 7* unix seqpacket 1\n"
	got, ok := pfDescriptorTable([]byte(header+rows), 41)
	if !ok || !reflect.DeepEqual(got, []int{0, 1, 2, 7}) {
		t.Fatal("descriptor/source shape disagrees")
	}
	for _, value := range []string{"", header, header + rows + "32766 helper.test 41 7* unix seqpacket 1\n", header + strings.ReplaceAll(rows, " 41 ", " 42 "), header + strings.ReplaceAll(rows, " 7* ", " 128* "), header + strings.ReplaceAll(rows, " 7* ", " 07* "), header + strings.ReplaceAll(rows, " 7* ", " mystery* "), header + strings.ReplaceAll(rows, " wd ", " text "), strings.TrimSuffix(header+rows, "\n"), strings.Repeat("a", 65537), strings.Replace(header+rows, " FD ", " UNKNOWN ", 1)} {
		if _, ok := pfDescriptorTable([]byte(value), 41); ok {
			t.Fatal("malformed, foreign, duplicate or incomplete baseline accepted")
		}
	}
	if _, ok := pfDescriptorTable([]byte(header+rows), 0); ok {
		t.Fatal("unowned pid accepted")
	}
	// Native restoration compares descriptor sets, so even equal counts at new
	// slots cannot mask a leaked capability or displaced original descriptor.
	displaced := strings.Replace(header+rows, " 7* ", " 8* ", 1)
	next, ok := pfDescriptorTable([]byte(displaced), 41)
	if !ok || reflect.DeepEqual(next, got) {
		t.Fatal("descriptor displacement hidden by equal count")
	}
}
