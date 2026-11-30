// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestRuleForwardingRefusesUnqualifiedHosts(t *testing.T) {
	if RunRulesForwarding(context.Background(), RuleConfig{}, strings.NewReader("kill\nrestart\nstop\n"), io.Discard) == nil {
		t.Fatal("unqualified forwarding controller ran")
	}
	if RunRulesActiveForwarding(context.Background(), RuleConfig{}, strings.NewReader("kill\nrestart\nstop\n"), io.Discard) == nil {
		t.Fatal("unqualified active forwarding controller ran")
	}
}

func TestRuleForwardingIdleInventoryRefusesSurvivorsAndUnknownOwnership(t *testing.T) {
	other := "1 0 0 0 init\n20 1 65534 65534 arxwall-core\n"
	listener := "10 1 0 0 listener\n"
	if !ruleForwardingIdleProcesses([]byte(other+listener), 10) || !ruleForwardingIdleProcesses([]byte(other), 0) {
		t.Fatal("known idle inventory refused")
	}
	for _, bad := range []string{
		"11 10 0 0 dispatch\n", "11 1 32765 0 unknown\n", "11 1 0 32765 unknown\n",
		"11 1 0 0 worker\n", "11 1 0 0 arxwall-rule-r\n", "11 1 0 0 arxwall-rule-read\n",
		"11 -1 0 0 unknown\n", "011 1 0 0 unknown\n", "0 1 0 0 unknown\n",
		"11 1 0 0 unknown extra\n", "11 1 root 0 unknown\n", "garbage\n",
	} {
		if ruleForwardingIdleProcesses([]byte(other+listener+bad), 10) {
			t.Fatalf("unsafe inventory accepted: %q", bad)
		}
	}
	for _, data := range []string{"", other, other + "10 1 65534 0 listener\n", other + "10 1 0 65534 listener\n", strings.Repeat("x", (2<<20)+1)} {
		if ruleForwardingIdleProcesses([]byte(data), 10) {
			t.Fatal("missing, oversized or non-root listener accepted")
		}
	}
	if ruleForwardingIdleProcesses([]byte(other+"11 1 32765 32765 worker\n"), 0) {
		t.Fatal("dead listener allowed a worker survivor")
	}
}

func TestRuleForwardingRetainsEveryRowCounterAndSuccessfulTime(t *testing.T) {
	fixtures, e := ruleFixtures()
	if e != nil {
		t.Fatal(e)
	}
	pair := func() (object, object) {
		ready, _ := decode(fixtures["precision-page"])
		p := obj(ready["page"])
		rows := p["items"].([]any)
		second := object{}
		for k, v := range obj(rows[0]) {
			second[k] = v
		}
		second["number"] = json.Number("4")
		second["label"] = "second"
		p["items"] = append(rows, second)
		p["limit"] = json.Number("500")
		p["next_cursor"] = nil
		data, _ := json.Marshal(ready)
		ready, _ = decode(data)
		stale, _ := decode(data)
		obj(stale["observation"])["generation"] = "01000000000000000000000000000000.2"
		for _, key := range []string{"started", "completed", "as_of"} {
			obj(stale["observation"])[key] = "2026-10-08T00:00:01Z"
		}
		for _, key := range []string{"attempt_started", "attempt_completed"} {
			obj(stale["section"])[key] = "2026-10-08T00:00:01Z"
		}
		obj(stale["section"])["state"] = "stale"
		obj(stale["section"])["latest_status"] = "native-error"
		return ready, stale
	}
	a, b := pair()
	if !ruleForwardingRetained(a, b) {
		t.Fatal("exact successful rule facts were not retained")
	}
	mutations := []func(object){
		func(v object) { v["scope"] = "all-rules" },
		func(v object) { v["scanned"] = json.Number("6") },
		func(v object) { obj(v["section"])["facts_started"] = nil },
		func(v object) { obj(v["section"])["facts_completed"] = nil },
		func(v object) { obj(v["section"])["facts_completed"] = "2026-10-08T00:00:01Z" },
		func(v object) {
			obj(v["section"])["facts_started"] = "2026-10-08T00:00:01Z"
			obj(v["section"])["facts_completed"] = "2026-10-08T00:00:01Z"
		},
		func(v object) { obj(v["section"])["state"] = "ready" },
		func(v object) { obj(v["section"])["latest_status"] = "timeout" },
		func(v object) { obj(v["observation"])["generation"] = generation(a) },
		func(v object) { obj(v["page"])["items"] = []any{} },
		func(v object) { obj(v["page"])["next_cursor"] = "incomplete" },
	}
	for _, key := range append([]string{"number", "label"}, ruleKeys...) {
		for _, index := range []int{0, 1} {
			mutations = append(mutations, func(v object) {
				row := obj(obj(v["page"])["items"].([]any)[index])
				if key == "number" {
					row[key] = json.Number("3")
				} else {
					row[key] = "0"
				}
			})
		}
	}
	for i, mutate := range mutations {
		a, b := pair()
		mutate(b)
		if ruleForwardingRetained(a, b) {
			t.Fatal("changed or incomplete retained facts accepted", i)
		}
	}
	missing, _ := decode(fixtures["missing"])
	if ruleForwardingRetained(a, missing) {
		t.Fatal("missing represented as retained zero")
	}
}
