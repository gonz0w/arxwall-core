// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestPFForwardingRefusesImplicitAndNonNativeCandidates(t *testing.T) {
	for _, c := range []PFConfig{{}, {Disposable: true, Core: "relative", Control: "relative", Launcher: "relative"}} {
		if RunPFForwarding(context.Background(), c, strings.NewReader("kill\n"), io.Discard) == nil {
			t.Fatal("implicit/native authority bypass")
		}
	}
}

func TestPFForwardingRetentionRefusesZeroFreshFactsAndChangedSuccessfulTimes(t *testing.T) {
	pair := func() (object, object) {
		ready, stale := pfExample(t, "ready-precision"), pfExample(t, "stale-native-error")
		obj(stale["observation"])["generation"] = "01000000000000000000000000000000.2"
		return ready, stale
	}
	ready, stale := pair()
	if !pfRetained(ready, stale) {
		t.Fatal("honest retained exact uint64 reading refused")
	}
	changes := map[string]func(object){
		"fabricated zero":      func(v object) { obj(obj(v["pf"])["facts"])["state_count"] = "0" },
		"changed enabled":      func(v object) { obj(obj(v["pf"])["facts"])["enabled"] = true },
		"new successful start": func(v object) { obj(v["pf"])["facts_started"] = "2026-10-08T00:00:01Z" },
		"new successful end":   func(v object) { obj(v["pf"])["facts_completed"] = "2026-10-08T00:00:01Z" },
		"fresh":                func(v object) { obj(v["pf"])["state"] = "ready"; obj(v["pf"])["latest_status"] = "ready" },
		"other failure":        func(v object) { obj(v["pf"])["latest_status"] = "timeout" },
		"same generation":      func(v object) { obj(v["observation"])["generation"] = generation(ready) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			a, b := pair()
			change(b)
			if pfRetained(a, b) {
				t.Fatal("false retained facts accepted")
			}
		})
	}
	if pfRetained(ready, pfExample(t, "missing-native-error")) {
		t.Fatal("missing substituted for retained stale facts")
	}
}
