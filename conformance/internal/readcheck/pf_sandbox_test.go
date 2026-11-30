// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"strings"
	"testing"
)

const kernelProfileFixture = `{"version":1,"kind":"independent-pf-kernel-profile","ids":[32766,32766,32766,32766,32766,32766],"group_count":0,"pledged":true,"promises":["stdio","unix","recvfd","pf"],"unknown_promises":false,"unveil_active":true,"unveil_locked":true,"live":true}` + "\n"

func TestPFKernelProfileRequiresSavedIDsEmptyGroupsAndExactSandbox(t *testing.T) {
	if !pfKernelIdentity([]byte(kernelProfileFixture)) || !pfKernelSandbox([]byte(kernelProfileFixture)) {
		t.Fatal("complete kernel profile refused")
	}
	for index := 0; index < 6; index++ {
		v, _ := decode([]byte(kernelProfileFixture))
		v["ids"].([]any)[index] = json.Number("0")
		b, _ := json.Marshal(v)
		b = append(b, '\n')
		if pfKernelIdentity(b) || pfKernelSandbox(b) {
			t.Fatal("retained privileged real/effective/saved ID accepted")
		}
	}
	for _, key := range []string{"pledged", "unveil_active", "unveil_locked", "live"} {
		v, _ := decode([]byte(kernelProfileFixture))
		v[key] = false
		b, _ := json.Marshal(v)
		b = append(b, '\n')
		if !pfKernelIdentity(b) || pfKernelSandbox(b) {
			t.Fatal("same-identity incomplete sandbox accepted")
		}
	}
	for _, bad := range []string{
		strings.Replace(kernelProfileFixture, `"group_count":0`, `"group_count":1`, 1),
		strings.Replace(kernelProfileFixture, `"unknown_promises":false`, `"unknown_promises":true`, 1),
		strings.Replace(kernelProfileFixture, `"recvfd","pf"`, `"recvfd","exec"`, 1),
		strings.Replace(kernelProfileFixture, `"recvfd","pf"`, `"recvfd","pf","inet"`, 1),
		strings.Replace(kernelProfileFixture, `"recvfd","pf"`, `"pf","pf"`, 1),
		strings.Replace(kernelProfileFixture, `"recvfd","pf"`, `"pf"`, 1),
	} {
		if pfKernelSandbox([]byte(bad)) {
			t.Fatal("expanded/missing/duplicate sandbox or groups accepted")
		}
	}
	// Native promise order is a presentation choice; exact membership matters.
	reordered := strings.Replace(kernelProfileFixture, `"stdio","unix","recvfd","pf"`, `"pf","recvfd","unix","stdio"`, 1)
	if !pfKernelSandbox([]byte(reordered)) {
		t.Fatal("equivalent native promise order refused")
	}
}
func TestPFKernelProfileRejectsMalformedMetadata(t *testing.T) {
	for _, bad := range []string{
		strings.TrimSuffix(kernelProfileFixture, "\n"),
		strings.Replace(kernelProfileFixture, `"version":1`, `"version":true`, 1),
		strings.Replace(kernelProfileFixture, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(kernelProfileFixture, `"live":true`, `"live":true,"private":0`, 1),
		strings.Replace(kernelProfileFixture, `"pledged":true`, `"pledged":1`, 1),
		strings.Replace(kernelProfileFixture, `"group_count":0`, `"group_count":null`, 1),
		strings.Replace(kernelProfileFixture, `"group_count":0`, `"group_count":17`, 1),
		strings.Replace(kernelProfileFixture, `"group_count":0`, `"group_count":-1`, 1),
		strings.Replace(kernelProfileFixture, `"promises":["stdio","unix","recvfd","pf"]`, `"promises":null`, 1),
		strings.Replace(kernelProfileFixture, `"ids":[32766,32766,32766,32766,32766,32766]`, `"ids":[32766,32766,32766,32766,32766]`, 1),
		strings.Replace(kernelProfileFixture, `"ids":[32766`, `"ids":["32766"`, 1),
		kernelProfileFixture + kernelProfileFixture,
	} {
		if _, ok := pfKernelProfile([]byte(bad)); ok {
			t.Fatal("corrupted kernel metadata accepted")
		}
	}
}
func TestPFReadOnlyCapabilityRejectsWritableForeignAndDisplacedDescriptors(t *testing.T) {
	header := "USER CMD PID FD DEV INUM MODE R/W SZ|DV NAME\n"
	row := "32766 helper.test 41 7 4,0 123 20600 re 73,0 /dev/pf\n"
	baseline := []int{0, 1, 2, 7, 8}
	if fd, ok := pfReadOnlyCapability([]byte(header+row), 41, baseline); !ok || fd != 7 {
		t.Fatal("read-only CLOEXEC native capability refused")
	}
	for _, bad := range []string{
		header + strings.Replace(row, " re ", " rw ", 1),
		header + strings.Replace(row, " re ", " r ", 1),
		header + strings.Replace(row, " re ", " rep ", 1),
		header + strings.Replace(row, " re ", " ree ", 1),
		header + strings.Replace(row, " 7 ", " 9 ", 1),
		header + strings.Replace(row, " 7 ", " 7* ", 1),
		header + strings.Replace(row, " 7 ", " 2 ", 1),
		header + strings.Replace(row, " 41 ", " 42 ", 1),
		header + strings.Replace(row, "20600", "100600", 1),
		header + strings.Replace(row, "20600", "600", 1),
		header + strings.Replace(row, " 123 ", " 0 ", 1),
		header + strings.Replace(row, " 123 ", " 123* ", 1),
		header + strings.Replace(row, "73,0", "pf", 1),
		header + strings.Replace(row, "/dev/pf", "/dev/null", 1),
		header + row + row,
		strings.TrimSuffix(header+row, "\n"),
		strings.Replace(header+row, " NAME", "", 1),
	} {
		if _, ok := pfReadOnlyCapability([]byte(bad), 41, baseline); ok {
			t.Fatal("writable, foreign, extra, malformed or displaced capability accepted")
		}
	}
	if _, ok := pfReadOnlyCapability([]byte(header+row), 41, []int{0, 1, 2, 8}); ok {
		t.Fatal("unobserved descriptor qualifies")
	}
}
