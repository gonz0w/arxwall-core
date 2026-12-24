// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestDraftKeepsPublicationLinks(t *testing.T) {
	vec, _ := publicationVectors(t)
	base, err := ParseCandidate([]byte(vec[0].Policy))
	if err != nil {
		t.Fatal(err)
	}
	original := base.Canonical()
	for _, action := range []string{"remove", "disable"} {
		if got, e := EditRule(base, RuleEdit{Action: action, ID: "published-web"}); e != ErrRuleLinked || got != nil {
			t.Fatalf("%s broke publication", action)
		}
	}
	var doc struct{ Rules []json.RawMessage }
	if err := json.Unmarshal(original, &doc); err != nil {
		t.Fatal(err)
	}
	change := RuleEdit{Action: "replace", ID: "published-web", Rule: bytes.Replace(doc.Rules[0], []byte(`"allow"`), []byte(`"deny"`), 1)}
	if got, e := EditRule(base, change); e == nil || got != nil {
		t.Fatal("invalid linked authorization accepted")
	}
	change.Rule = bytes.Replace(doc.Rules[0], []byte("Explicit backend access"), []byte("New description"), 1)
	next, e := EditRule(base, change)
	if e != nil || !bytes.Equal(next.Canonical(), bytes.Replace(original, []byte("Explicit backend access"), []byte("New description"), 1)) {
		t.Fatal("edit altered other policy objects", e)
	}
	if !bytes.Equal(original, base.Canonical()) {
		t.Fatal("original candidate mutated")
	}
}

func TestDraftMaximumAndMissingRule(t *testing.T) {
	for _, v := range goldens(t).Valid {
		c, err := ParseCandidate([]byte(v.Input))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct{ Rules []json.RawMessage }
		if json.Unmarshal(c.Canonical(), &doc) != nil {
			t.Fatal("invalid fixture")
		}
		if len(doc.Rules) != 512 {
			continue
		}
		var rule map[string]any
		if json.Unmarshal(doc.Rules[0], &rule) != nil {
			t.Fatal("invalid rule fixture")
		}
		rule["id"] = "additional"
		raw, err := json.Marshal(rule)
		if err != nil {
			t.Fatal(err)
		}
		if got, e := EditRule(c, RuleEdit{Action: "add", Rule: raw}); e != ErrInput || got != nil {
			t.Fatal("rule limit bypassed", e)
		}
		if got, e := EditRule(c, RuleEdit{Action: "remove", ID: "absent"}); e != ErrRuleMissing || got != nil {
			t.Fatal("missing rule removed")
		}
		return
	}
	t.Fatal("maximum rule test vector missing")
}
