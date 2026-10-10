// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestServiceParserPresenceStatesAndExactNames(t *testing.T) {
	rows, err := parseServices([]byte("S sshd\nT+ sshd\nZ/12 ntpd\nR+<>cEKNpsUuVX/0 ntpd\nI kernel name with spaces\nD sshd-copy\nS SSHD\nS sshd extra\n"))
	if err != nil || !ValidServices(rows) || len(rows) != 12 {
		t.Fatal("complete scan rejected")
	}
	want := serviceRows()
	want[4].ObservedProcesses, want[4].ZombieProcesses = 2, 1
	want[8].ObservedProcesses, want[8].StoppedProcesses = 2, 1
	if !reflect.DeepEqual(rows, want) {
		t.Fatal("exact accounting names or state counts lost")
	}
	rows, err = parseServices([]byte(" S\tprivate escaped\\040name\n"))
	if err != nil || !reflect.DeepEqual(rows, serviceRows()) {
		t.Fatal("unrelated process created facts")
	}
}

func TestServiceParserRejectsIncompleteAndUnfamiliarOutput(t *testing.T) {
	for _, input := range []string{"", "\n", "S sshd", "S\n", "S \n", "S sshd\n\n", "Q sshd\n", "S? sshd\n", "S/ sshd\n", "S/0+ sshd\n", "S/0/1 sshd\n", "S sshd\x00\n", "S \x7fname\n", "S \u0085name\n", "S \xff\n"} {
		rows, err := parseServices([]byte(input))
		if !errors.Is(err, errMalformed) || rows != nil {
			t.Fatal("invalid output became absence/presence")
		}
	}
}

func TestServiceParserAllocationAndCountBounds(t *testing.T) {
	for _, tc := range []struct {
		data string
		want error
	}{
		{strings.Repeat("S sshd\n", maxLines), nil},
		{strings.Repeat("S sshd\n", maxLines+1), errLimit},
		{"S " + strings.Repeat("x", maxLine-2) + "\n", nil},
		{"S " + strings.Repeat("x", maxLine-1) + "\n", errLimit},
		{strings.Repeat("S "+strings.Repeat("x", 4093)+"\n", 1024), nil},
		{strings.Repeat("S "+strings.Repeat("x", 4093)+"\n", 1024) + "S x\n", errLimit},
	} {
		rows, err := parseServices([]byte(tc.data))
		if !errors.Is(err, tc.want) || err == nil && !ValidServices(rows) || err != nil && rows != nil {
			t.Fatal("service input bound failed")
		}
		if len(tc.data) == len("S sshd\n")*maxLines && rows[8].ObservedProcesses != maxLines {
			t.Fatal("maximum count lost")
		}
	}
}

func TestServiceReadFailureHasNoFacts(t *testing.T) {
	for _, status := range []Status{PermissionDenied, Timeout, Canceled, NativeError, LimitExceeded} {
		s := readSection(context.Background(), func(context.Context, command, time.Duration, int) execution {
			return execution{status, []byte("S sshd\n")}
		}, servicesRead, parseServices)
		if s.Status != status || s.Facts != nil {
			t.Fatal("failed read published partial facts")
		}
	}
}

func FuzzServices(f *testing.F) {
	for _, seed := range []string{"S sshd\n", "T+ ntpd\nZ/12 ntpd\n", "R+<>cEKNpsUuVX/0 private name\n", "", "S/0/1 sshd\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		rows, err := parseServices(input)
		if err != nil && rows != nil || err == nil && !ValidServices(rows) {
			t.Fatal("partial or invalid service facts escaped")
		}
	})
}
