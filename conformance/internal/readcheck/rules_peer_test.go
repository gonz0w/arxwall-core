// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func peerProbeVector(mode int) object {
	return object{"version": json.Number("1"), "kind": "independent-rule-peer-denial-probe", "profile": "openbsd-7.9-amd64", "mode": json.Number(strconv.Itoa(mode)), "connected": json.Number("32"), "eof": json.Number("32"), "sent_bytes": json.Number("0"), "received_bytes": json.Number("0"), "identity_verified": true, "peer_root_verified": true, "bounded": true, "descriptors_restored": true}
}
func TestRulePeerDenialRequiresExactNativeIdentityConnectionEOFAndBounds(t *testing.T) {
	for mode := 1; mode <= 3; mode++ {
		data, _ := json.Marshal(peerProbeVector(mode))
		if !validRulePeerProbe(data, mode) {
			t.Fatal("fixed complete probe refused")
		}
	}
	for key, value := range map[string]any{"version": true, "kind": "other", "profile": "portable", "mode": json.Number("2"), "connected": json.Number("31"), "eof": json.Number("0"), "sent_bytes": json.Number("1"), "received_bytes": json.Number("1"), "identity_verified": false, "peer_root_verified": false, "bounded": false, "descriptors_restored": false, "pid": 1} {
		v := peerProbeVector(1)
		v[key] = value
		data, _ := json.Marshal(v)
		if validRulePeerProbe(data, 1) {
			t.Fatalf("accepted contradiction %s", key)
		}
	}
	v := peerProbeVector(1)
	delete(v, "eof")
	data, _ := json.Marshal(v)
	if validRulePeerProbe(data, 1) {
		t.Fatal("missing EOF accepted")
	}
	data, _ = json.Marshal(peerProbeVector(1))
	if validRulePeerProbe(append(data, []byte("{}")...), 1) || validRulePeerProbe(data, 0) || validRulePeerProbe(data, 4) {
		t.Fatal("trailing frame or arbitrary mode")
	}
}
func TestRulePeerReservedIDsAndDescriptorPropertiesRemainPrivateAndExact(t *testing.T) {
	if !rulePeerIDsAbsent([]byte("1 0 0 0 0\n2 65534 65534 65534 65534\n")) {
		t.Fatal("clean identities refused")
	}
	for _, v := range []string{"", "1 0 0 0 0", "x 0 0 0 0\n", "1 0 0 0\n", "1 01 0 0 0\n", "1 32764 0 0 0\n", "1 0 32764 0 0\n", "1 0 0 32764 0\n", "1 0 0 0 32764\n"} {
		if rulePeerIDsAbsent([]byte(v)) {
			t.Fatal("unresolved identity accepted")
		}
	}
	header := "USER CMD PID FD DEV INUM MODE R/W SZ|DV\n"
	rows := "root listener 41 0 0,0 3 020666 rw 1\nroot listener 41 1 0,0 3 020666 rw 1\nroot listener 41 2 0,0 3 020666 rw 1\nroot listener 41 3 0,0 5 0100600 rw 0\nroot listener 41 4* unix stream 0x1234\n"
	before, ok := rulePeerDescriptors([]byte(header+rows), 41)
	if !ok {
		t.Fatal("native five-slot table refused")
	}
	after, ok := rulePeerDescriptors([]byte(header+strings.Replace(rows, " 5 0100600 ", " 6 0100600 ", 1)), 41)
	if !ok || reflect.DeepEqual(before, after) {
		t.Fatal("same-slot journal replacement hidden")
	}
	for _, bad := range []string{strings.Replace(rows, " 4* ", " 5* ", 1), rows + "root listener 41 6* unix stream 0x5678\n", strings.ReplaceAll(rows, " 41 ", " 42 ")} {
		if _, ok := rulePeerDescriptors([]byte(header+bad), 41); ok {
			t.Fatal("extra/displaced/foreign descriptor table")
		}
	}
}
func TestRulePeerPreparedCohortBarrierAndOwnedFailureCleanup(t *testing.T) {
	for _, scenario := range []string{"pass", "bad-ready", "bad-result", "withheld-ready"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			create := func(ctx context.Context, mode int) *exec.Cmd {
				data, _ := json.Marshal(peerProbeVector(mode))
				script := `printf ready > "$1/ready-$2"
if [ "$2" = 2 ] && [ "$4" = bad-ready ]; then printf 'BAD\n'; exit 1; fi
if [ "$2" = 2 ] && [ "$4" = withheld-ready ]; then IFS= read -r release <&3; exit 1; fi
printf 'READY\n'
IFS= read -r release <&3 || :
test "$release" = g || exit 1
for mode in 1 2 3; do test -f "$1/ready-$mode" || exit 1; done
if [ "$2" = 2 ] && [ "$4" = bad-result ]; then printf '{}\n'; exit 0; fi
printf '%s\n' "$3"`
				return exec.CommandContext(ctx, "/bin/sh", "-c", script, "owned-peer-test", dir, strconv.Itoa(mode), string(data), scenario)
			}
			start := time.Now()
			ok := rulePeerMixedWith(ctx, create)
			if ok != (scenario == "pass") || time.Since(start) > 4*time.Second {
				t.Fatal("barrier/failure cleanup did not satisfy owned bounded result")
			}
		})
	}
}
func TestRulePeerEvidencePublishesOnlyFixedPhaseModeAndCount(t *testing.T) {
	data, e := json.Marshal(RulePeerEvidence{"mixed", 3, 32})
	if e != nil || string(data) != `{"phase":"mixed","mode":3,"denials":32}` {
		t.Fatal("private or unbounded evidence")
	}
}
