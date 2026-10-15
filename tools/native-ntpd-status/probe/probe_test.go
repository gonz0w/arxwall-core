// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"strings"
	"testing"
)

func TestDescriptorCensusIncludesOpenBSDSocketMarkers(t *testing.T) {
	// Synthetic rows follow the release-pinned usr.bin/fstat/fstat.c PREFIX,
	// vtrans and socktrans formatters. These are not captured process data.
	header := "USER     CMD          PID   FD MOUNT INUM MODE R/W SZ|DV\n"
	rows := "32764 fixture 123 text / 1 -r-xr-xr-x r 1\n" +
		"32764 fixture 123 wd / 2 drwxr-xr-x r 1\n" +
		"32764 fixture 123 root / 2 drwxr-xr-x r 1\n" +
		"32764 fixture 123 0 / 3 crw-rw-rw- rw null\n" +
		"32764 fixture 123 1 / 3 crw-rw-rw- rw null\n" +
		"32764 fixture 123 2 / 3 crw-rw-rw- rw null\n" +
		"32764 fixture 123 3* unix stream\n" +
		"32764 fixture 123 4* unix stream\n"
	if got := descriptorCount([]byte(header + rows)); got != 5 {
		t.Fatalf("socket FDs omitted: got %d", got)
	}
	for _, token := range []string{"3**", "03", "-1", "16", "unknown"} {
		if descriptorCount([]byte(header+strings.Replace(rows, "3*", token, 1))) != -1 {
			t.Fatalf("unrecognized FD token admitted: %q", token)
		}
	}
	for _, data := range []string{rows, header + rows + "32764 fixture 123 4* unix stream\n", header + "truncated\n", strings.Repeat("\n", 128)} {
		if descriptorCount([]byte(data)) != -1 {
			t.Fatal("invalid or duplicate census admitted")
		}
	}
}
