// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
)

func example(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func runDraft(t *testing.T, input, args string) string {
	t.Helper()
	var out, diag bytes.Buffer
	if rc := draft(strings.Fields(args), strings.NewReader(input), &out, &diag); rc != 0 || diag.Len() != 0 {
		t.Fatalf("%s failed (%d) %s", args, rc, diag.String())
	}
	return out.String()
}

func TestDraftWalkthrough(t *testing.T) {
	base, rule := example(t, "lan-dmz"), example(t, "allow-web")
	if help := runDraft(t, "", "--help"); !strings.Contains(help, "draft review") || !strings.Contains(help, "stdin") {
		t.Fatal("help missing workflow")
	}
	next := runDraft(t, base+rule, "add before deny-web")
	list := runDraft(t, next, "list")
	for _, want := range []string{"1. allow-web", "2. deny-web", "enabled allow ipv4", "lan [192.0.2.25/32] -> dmz [198.51.100.20/32]", "service https"} {
		if !strings.Contains(list, want) {
			t.Errorf("missing %q in %s", want, list)
		}
	}
	review := runDraft(t, base+next, "review")
	for _, want := range []string{"Offline intent", "unknown", "Added rule allow-web", "Moved rule deny-web from position 1 to 2", "Base sha256:", "Proposed sha256:"} {
		if !strings.Contains(review, want) {
			t.Errorf("missing %q in %s", want, review)
		}
	}
	disabled := runDraft(t, next, "disable allow-web")
	if diff := runDraft(t, next+disabled, "review"); !strings.Contains(diff, "disabled allow") || !strings.Contains(diff, "enabled allow") {
		t.Fatal(diff)
	}
	if enabled := runDraft(t, disabled, "enable allow-web"); enabled != next {
		t.Fatal("toggle changed unrelated intent")
	}
	last := runDraft(t, next, "move allow-web last")
	if last != runDraft(t, base+rule, "add") || runDraft(t, last, "move allow-web before deny-web") != next {
		t.Fatal("inconsistent order")
	}
	replaced := runDraft(t, next+strings.ReplaceAll(rule, "192.0.2.25", "192.0.2.26"), "replace allow-web")
	if diff := runDraft(t, next+replaced, "review"); !strings.Contains(diff, "192.0.2.25/32") || !strings.Contains(diff, "192.0.2.26/32") {
		t.Fatal(diff)
	}
	removed := runDraft(t, replaced, "remove allow-web")
	if !strings.Contains(runDraft(t, replaced+removed, "review"), "Removed rule allow-web") || !strings.Contains(runDraft(t, base+removed, "review"), "No policy intent changes") {
		t.Fatal("removal did not restore original intent")
	}
}

func TestDraftReviewIncludesIndirectChanges(t *testing.T) {
	base := example(t, "lan-dmz")
	next := strings.NewReplacer("HTTPS", "Alternate HTTPS", "443", "8443", "LAN", "Trusted").Replace(base)
	out := runDraft(t, base+next, "review")
	for _, want := range []string{"Changed service https", "Changed zone lan", "Changed management path", "8443"} {
		if !strings.Contains(out, want) {
			t.Errorf("incomplete change review, missing %s", want)
		}
	}
	if strings.Contains(out, "Changed rule") {
		t.Fatal("inferred rule changes")
	}
}

func TestDraftRefusalsNeverReturnPartialPolicies(t *testing.T) {
	base, rule := example(t, "lan-dmz"), example(t, "allow-web")
	for _, tc := range []struct{ args, input string }{
		{"apply", base}, {"list --state-dir private", base}, {"move deny-web", base},
		{"move deny-web before deny-web", base}, {"move deny-web before missing", base},
		{"remove missing", base}, {"enable", base}, {"replace deny-web", base + rule},
		{"add", base}, {"review", base}, {"review", base + base + "{}"}, {"list", base + base},
		{"add", base + rule + "private"}, {"add", base + strings.Replace(rule, "https", "private", 1)},
		{"add", base + strings.Replace(rule, "allow-web", "deny-web", 1)},
		{"add", base + strings.Replace(rule, "{", `{"id":"private",`, 1)},
		{"add", base + strings.Replace(rule, "allow-web", "\xff", 1)},
		{"add", base + strings.Replace(rule, "Web from", `\ud800`, 1)},
		{"review", strings.Replace(base, "{", `{"version":1,`, 1) + base},
		{"add", base + strings.Replace(rule, "true", "null", 1)},
		{"list", base + strings.Repeat(" ", 256*1024)}, {"review", base + base + strings.Repeat(" ", 512*1024)},
	} {
		var out, diag bytes.Buffer
		if draft(strings.Fields(tc.args), strings.NewReader(tc.input), &out, &diag) == 0 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "private") {
			t.Fatalf("unsafe result for %s", tc.args)
		}
	}
}

type shortOutput struct{}

func (shortOutput) Write(b []byte) (int, error) { return len(b) - 1, nil }
func TestDraftWriteFailure(t *testing.T) {
	if draft([]string{"list"}, strings.NewReader(example(t, "lan-dmz")), shortOutput{}, io.Discard) == 0 {
		t.Fatal("short write succeeded")
	}
}
