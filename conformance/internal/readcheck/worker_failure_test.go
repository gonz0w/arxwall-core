// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func workerFrameExample(t *testing.T) []byte {
	t.Helper()
	f := workerFrame{Version: 1}
	f.Rules.Scope, f.Rules.Scanned = "main-labelled-only", 5
	for i, label := range []string{"echo traffic", "same label", "same label"} {
		f.Rules.Counters = append(f.Rules.Counters, workerRow{Number: uint32(i + 1), Label: label, BytesIn: ^uint64(0)})
	}
	data, e := json.Marshal(f)
	if e != nil {
		t.Fatal(e)
	}
	return data
}

func TestIndependentWorkerFrame(t *testing.T) {
	data := workerFrameExample(t)
	rows, ok := workerRows(data)
	if !ok || len(rows) != 3 || rows[0]["bytes_in"] != "18446744073709551615" {
		t.Fatal("exact native wire integers lost")
	}
	for name, input := range map[string][]byte{
		"empty fixture is not native facts": []byte(emptyWorkerFrame),
		"trailing newline":                  append(append([]byte{}, data...), '\n'),
		"duplicate version":                 []byte(strings.Replace(string(data), `"version":1`, `"version":2,"version":1`, 1)),
		"unknown field":                     []byte(strings.Replace(string(data), `"version":1`, `"extra":0,"version":1`, 1)),
		"changed rule number":               []byte(strings.Replace(string(data), `"number":2`, `"number":1`, 1)),
		"changed label":                     []byte(strings.Replace(string(data), `echo traffic`, `wrong traffic`, 1)),
		"numeric strings":                   []byte(strings.Replace(string(data), `"bytes_in":18446744073709551615`, `"bytes_in":"18446744073709551615"`, 1)),
		"overflow":                          []byte(strings.Replace(string(data), `18446744073709551615`, `18446744073709551616`, 1)),
		"double frame":                      append(append([]byte{}, data...), data...),
		"oversized":                         []byte(strings.Repeat("x", workerFrameLimit+1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := workerRows(input); ok {
				t.Fatal("poisoned worker facts accepted")
			}
		})
	}
}

func TestIndependentWorkerOutcomes(t *testing.T) {
	for mode, code := range []int{72, 72, 73, 74, 75, 0, 0} {
		mode++
		var data []byte
		if mode >= 6 {
			data = []byte(emptyWorkerFrame)
		}
		if !workerOutcome(mode, code, data, 3*time.Second) {
			t.Fatal("expected fixture outcome rejected", mode)
		}
		for _, bad := range []struct {
			code    int
			data    []byte
			elapsed time.Duration
		}{
			{code + 1, data, 3 * time.Second}, {code, append(append([]byte{}, data...), 'x'), 3 * time.Second}, {code, data, 9 * time.Second}, {code, data, -time.Nanosecond},
		} {
			if workerOutcome(mode, bad.code, bad.data, bad.elapsed) {
				t.Fatal("invalid exit/frame/deadline accepted", mode)
			}
		}
		if mode <= 2 && workerOutcome(mode, code, data, 2*time.Second) {
			t.Fatal("early timeout mistaken for deadline", mode)
		}
	}
	if workerOutcome(0, 0, nil, time.Second) || workerOutcome(8, 0, nil, time.Second) {
		t.Fatal("unknown fixture accepted")
	}
}

func TestIndependentWorkerIdentityCleanup(t *testing.T) {
	if !workerUIDAbsent([]byte(" 1 0 0 0 0\n 15 65534 65534 65534 65534\n")) {
		t.Fatal("clean fixture refused")
	}
	for _, input := range []string{"", "1 0 0 0 0\n1 0 0 0 0", "0 0 0 0 0", "01 0 0 0 0", "1 0 0 0", "1 0 0 0 0 extra", "1 -1 0 0 0", "PID RUID UID RGID GID", "1 0 0 0 x", strings.Repeat("x", (2<<20)+1)} {
		if workerUIDAbsent([]byte(input)) {
			t.Fatal("ambiguous process inventory accepted")
		}
	}
	for column := 1; column <= 4; column++ {
		fields := []string{"15", "0", "0", "0", "0"}
		fields[column] = "32765"
		if workerUIDAbsent([]byte(strings.Join(fields, " "))) {
			t.Fatal("reserved identity survivor ignored", column)
		}
	}
}

func TestWorkerControllerRequiresExplicitDisposableNativeRoot(t *testing.T) {
	if _, e := RunWorkerFailures(context.Background(), false); e == nil {
		t.Fatal("implicit fixture authorization accepted")
	}
}

func FuzzWorkerFrameAndCleanup(f *testing.F) {
	f.Add([]byte(emptyWorkerFrame))
	f.Add([]byte("1 0 0 0 0\n15 32765 32765 32765 32765\n"))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		rows, ok := workerRows(data)
		if ok && (len(rows) != 3 || len(data) > workerFrameLimit) {
			t.Fatal("worker oracle escaped bounds")
		}
		if workerUIDAbsent(data) && (len(data) == 0 || len(data) > 2<<20) {
			t.Fatal("inventory oracle escaped bounds")
		}
	})
}
