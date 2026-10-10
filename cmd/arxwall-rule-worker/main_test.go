// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"errors"
	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
	"testing"
)

func TestEntryHasOnlyFixedModesAndCleanEnvironment(t *testing.T) {
	env := []string{"LANG=C", "LC_ALL=C"}
	if entryMode([]string{"/worker"}, env) != 1 || entryMode([]string{"/worker", "--supervise"}, env) != 2 {
		t.Fatal("fixed entries refused")
	}
	for _, args := range [][]string{nil, {"other"}, {"/worker", "--supervise", "extra"}, {"/worker", "--path=/tmp/other"}, {"/worker", "--help"}} {
		if entryMode(args, env) != 0 {
			t.Fatal("caller options accepted")
		}
	}
	for _, dirty := range [][]string{nil, {"LC_ALL=C", "LANG=C"}, {"LANG=C", "LC_ALL=C", "PATH=/bin"}, {"LANG=C", "LC_ALL=en_US.UTF-8"}} {
		if entryMode([]string{"/worker"}, dirty) != 0 {
			t.Fatal("inherited environment accepted")
		}
	}
}

func TestFailuresKeepDistinctFixedOutcomes(t *testing.T) {
	for _, item := range []struct {
		err  error
		code int
	}{
		{pfruleworker.ErrWorkerTimeout, 72}, {pfruleworker.ErrWorkerLimit, 73},
		{pfruleworker.ErrWorkerExit, 74}, {pfruleworker.ErrFrame, 75},
		{errors.New("synthetic refusal"), 71},
	} {
		if exitCode(errors.Join(item.err, errors.New("synthetic cleanup"))) != item.code {
			t.Fatal("failure outcome lost")
		}
	}
}
