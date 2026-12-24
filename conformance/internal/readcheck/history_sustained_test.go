// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"testing"
)

func TestHistoryCollectorLineage(t *testing.T) {
	const core = "32 1 32767 32767 core\n"
	const parent = "33 32 32767 32767 netstat\n"
	const child = "34 33 32767 32767 netstat\n"
	tree, ok := counterTree([]byte(child+core+parent), 32)
	if !ok || tree != [2]int{33, 34} {
		t.Fatal("owned pair rejected")
	}
	for _, bad := range []string{core + parent, parent + child, core + parent + child + child, core + parent + strings.Replace(child, "32767", "0", 1), core + parent + strings.Replace(child, "33", "1", 1), core + parent + strings.TrimSpace(child), core + parent + child + "35 33 32767 32767 netstat\n"} {
		if _, ok := counterTree([]byte(bad), 32); ok {
			t.Fatal("incomplete or ambiguous lineage accepted")
		}
	}
	if !counterTreeGone([]byte(core), 32, tree) {
		t.Fatal("clean census rejected")
	}
	for _, bad := range []string{"", core + parent, core + strings.Replace(child, "33", "1", 1), core + "35 34 0 0 other\n", core + "x\n", child} {
		if counterTreeGone([]byte(bad), 32, tree) {
			t.Fatal("unresolved cleanup accepted")
		}
	}
}

func TestSustainedPublicationAccounting(t *testing.T) {
	prefix := strings.Repeat("a", 32) + "."
	for _, tc := range []struct {
		end  string
		n    int
		want bool
	}{
		{prefix + "41", 55, true}, {prefix + "47", 61, true}, {prefix + "40", 54, false}, {prefix + "41", 54, false}, {prefix + "41", 56, false}, {prefix + "10", 24, false}, {strings.Repeat("b", 32) + ".41", 55, false}, {"", 55, false},
	} {
		if sustainedProgress(prefix+"11", tc.end, 25, tc.n, sustainedRounds) != tc.want {
			t.Fatal(tc)
		}
	}
}
