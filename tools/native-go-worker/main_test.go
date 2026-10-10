// SPDX-License-Identifier: BSD-3-Clause

package main

import "testing"

func TestFixedWorkerEnvironment(t *testing.T) {
	if !cleanEnvironment([]string{"LANG=C", "LC_ALL=C"}) {
		t.Fatal("fixed environment denied")
	}
	for _, env := range [][]string{nil, {"LANG=C"}, {"LC_ALL=C", "LANG=C"}, {"LANG=C", "LC_ALL=C", "LD_PRELOAD=/unsafe"}, {"LANG=C", "LC_ALL=other"}} {
		if cleanEnvironment(env) {
			t.Fatal("unreviewed environment accepted")
		}
	}
}
