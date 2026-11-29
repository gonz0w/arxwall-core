// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPublishedRulePagesAndAbsence(t *testing.T) {
	fixtures, e := ruleFixtures()
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"precision-page", "empty", "missing", "stale"} {
		v, e := decode(fixtures[name])
		if e != nil {
			t.Fatal(e)
		}
		rows, next, e := rulePage(v, generation(v))
		if e != nil {
			t.Fatal(name, e)
		}
		if name == "missing" && rows != nil || name == "empty" && (rows == nil || len(rows) != 0) || name == "precision-page" && (next == "" || rows[0]["bytes_in"] != "18446744073709551615") {
			t.Fatal("absence/precision", name)
		}
	}
	v, _ := decode(fixtures["empty"])
	v["scanned"] = json.Number("9")
	if _, _, e := rulePage(v, ""); e != nil {
		t.Fatal("all-unlabelled empty", e)
	}
	v, _ = decode(fixtures["precision-page"])
	obj(v["section"])["state"] = "stale"
	if _, _, e := rulePage(v, ""); e != nil {
		t.Fatal("age-related stale", e)
	}
	data, e := publicFixtures.ReadFile("fixtures/pf-rules-v1-examples.json")
	if e != nil {
		t.Fatal(e)
	}
	pinData, e := publicFixtures.ReadFile("fixtures/provenance.json")
	if e != nil {
		t.Fatal(e)
	}
	// Other top-level fields are intentionally not mapped as nested objects.
	var all map[string]json.RawMessage
	if json.Unmarshal(pinData, &all) != nil {
		t.Fatal("provenance")
	}
	var p map[string]any
	_ = json.Unmarshal(all["pf_rules"], &p)
	hash := sha256.Sum256(data)
	if p["sha256"] != hex.EncodeToString(hash[:]) || p["license"] != "BSD-3-Clause" || p["source_revision"] != "53f5996813be7e5e889e6f535e9083e01f52db3f" {
		t.Fatal("public fixture provenance")
	}
}
func TestMalformedRuleFactsCursorsAndOrdering(t *testing.T) {
	fixtures, _ := ruleFixtures()
	seed := fixtures["precision-page"]
	row := func(v object) object { return obj(obj(v["page"])["items"].([]any)[0]) }
	mutations := []func(object){
		func(v object) { delete(v, "scope") }, func(v object) { v["scope"] = "all-rules" }, func(v object) { v["scanned"] = nil }, func(v object) { v["scanned"] = json.Number("4097") }, func(v object) { v["scanned"] = json.Number("1") }, func(v object) { obj(v["section"])["count"] = json.Number("513") }, func(v object) { obj(v["section"])["facts_completed"] = nil }, func(v object) { obj(v["section"])["state"] = "missing" },
		func(v object) { obj(v["page"])["items"] = nil }, func(v object) { obj(v["page"])["items"] = []any{} }, func(v object) { obj(v["page"])["total"] = json.Number("1") }, func(v object) { delete(obj(v["page"]), "next_cursor") }, func(v object) { obj(v["page"])["next_cursor"] = "x" }, func(v object) { obj(v["page"])["offset"] = json.Number("1") },
		func(v object) { delete(row(v), "number") }, func(v object) { row(v)["number"] = nil }, func(v object) { row(v)["number"] = json.Number("4096") }, func(v object) { row(v)["number"] = json.Number("01") }, func(v object) { row(v)["label"] = "" }, func(v object) { row(v)["label"] = strings.Repeat("é", 32) }, func(v object) { row(v)["label"] = "bad\nlabel" },
	}
	for _, key := range ruleKeys {
		for _, bad := range []any{nil, json.Number("0"), "", "00", "-1", "18446744073709551616"} {
			mutations = append(mutations, func(v object) { row(v)[key] = bad })
		}
	}
	for i, mutate := range mutations {
		v, _ := decode(seed)
		mutate(v)
		if _, _, e := rulePage(v, ""); e == nil {
			t.Fatal("malformed rule page accepted", i)
		}
	}
	v, _ := decode(seed)
	items := obj(v["page"])["items"].([]any)
	second := object{}
	for k, value := range obj(items[0]) {
		second[k] = value
	}
	second["number"] = json.Number("4")
	obj(v["page"])["items"] = append(items, second)
	obj(v["page"])["limit"] = json.Number("2")
	obj(v["page"])["next_cursor"] = nil
	if _, _, e := rulePage(v, ""); e != nil {
		t.Fatal("duplicate labels/ordinal holes refused")
	}
	second["number"] = json.Number("1")
	if _, _, e := rulePage(v, ""); e == nil {
		t.Fatal("duplicate ordinal")
	}
	v, _ = decode(fixtures["missing"])
	v["scanned"] = json.Number("0")
	if _, _, e := rulePage(v, ""); e == nil {
		t.Fatal("missing fabricated scan zero")
	}
}
func TestNumberedRuleOracleAndMonotonicBracket(t *testing.T) {
	row, ok := ruleOracleLine([]byte("same label 5 7 9 3 4 4 5 2\n"), 2)
	if !ok || row["label"] != "same label" || row["packets_in"] != "3" || row["bytes_out"] != "5" {
		t.Fatal("independent labelled columns")
	}
	for _, line := range []string{"", "same label 5 8 9 3 4 4 5 2\n", "same label 5 7 9 03 4 4 5 2\n", "same label 5 7 9 3 4 4 5 2\nextra\n", "same label 5 0 0 18446744073709551615 0 1 0 2\n"} {
		if _, ok := ruleOracleLine([]byte(line), 2); ok {
			t.Fatal("malformed native oracle")
		}
	}
	high := object{}
	actual := object{}
	for k, v := range row {
		high[k] = v
		actual[k] = v
	}
	high["evaluations"] = "7"
	actual["evaluations"] = "6"
	if !ruleBracket([]object{row}, []object{actual}, []object{high}) {
		t.Fatal("ordinary counter churn refused")
	}
	for _, mutate := range []func(object){func(r object) { r["evaluations"] = "4" }, func(r object) { r["evaluations"] = "8" }, func(r object) { r["evaluations"] = "18446744073709551616" }, func(r object) { r["label"] = "other" }, func(r object) { r["number"] = json.Number("3") }} {
		copy := object{}
		for k, v := range actual {
			copy[k] = v
		}
		mutate(copy)
		if ruleBracket([]object{row}, []object{copy}, []object{high}) {
			t.Fatal("wrong/reset oracle accepted")
		}
	}
	if ruleBracket(nil, nil, nil) || ruleBracket([]object{high}, []object{actual}, []object{row}) {
		t.Fatal("empty/reset bounds accepted")
	}
}
func TestRuleHTMLRejectsFabricatedRowsAndTimes(t *testing.T) {
	fixtures, _ := ruleFixtures()
	v, _ := decode(fixtures["precision-page"])
	rows, next, _ := rulePage(v, "")
	s := obj(v["section"])
	panel := `<section class="section" aria-label="Labelled rule observation"><span class="badge">ready</span>Only labelled rows Unlabelled rules and nested anchors not rates may change or repeat across reloads`
	values := [][2]string{{"Observation scope", "main-labelled-only"}, {"Labelled rows", "2"}, {"Main rows scanned (including unlabelled)", "5"}, {"Latest collection result", "ready"}, {"Latest attempt started", ruleDisplayedTime(s["attempt_started"])}, {"Latest attempt completed", ruleDisplayedTime(s["attempt_completed"])}, {"Facts started", ruleDisplayedTime(s["facts_started"])}, {"Facts completed", ruleDisplayedTime(s["facts_completed"])}}
	for _, p := range values {
		panel += `<div><dt>` + p[0] + `</dt><dd>` + p[1] + `</dd></div>`
	}
	panel += `</section>`
	table := `<div class="table-scroll" role="region" aria-label="Labelled rule counters" tabindex="0"><table><tbody><tr><th scope="row" class="mono">1</th><td class="mono">&lt;label&gt;</td>`
	for _, key := range ruleKeys {
		table += `<td class="mono">` + text(rows[0][key]) + `</td>`
	}
	table += `</tr></tbody></table></div>`
	table += `<div class="pagination"><span>Offset 0 · Page limit 1 · Known rows 2</span><a href="/access/rules?cursor=` + next + `">Next page →</a></div>`
	body := []byte(`Observation <code>` + generation(v) + `</code>` + panel + table)
	if !ruleHTML(body, v) {
		t.Fatal("valid exact table refused")
	}
	for _, change := range [][2]string{{"18446744073709551615", "18446744073709551614"}, {"&lt;label&gt;", "<label>"}, {"Main rows scanned (including unlabelled)", "Labelled rows"}, {"</tbody>", "<tr><td>invented</td></tr></tbody>"}, {"Facts completed", "Facts missing"}, {"Offset 0", "Offset 1"}, {next, "changed"}} {
		if ruleHTML([]byte(strings.Replace(string(body), change[0], change[1], 1)), v) {
			t.Fatal("fabricated HTML accepted")
		}
	}
}
func TestRuleControllerRefusesPortableAndImplicitInvocation(t *testing.T) {
	for _, c := range []RuleConfig{{}, {Disposable: true}} {
		if _, e := RunRules(context.Background(), c); e == nil {
			t.Fatal("implicit/native boundary")
		}
	}
}
func FuzzRuleEnvelopeAndNativeOracle(f *testing.F) {
	fixtures, e := ruleFixtures()
	if e != nil {
		f.Fatal(e)
	}
	f.Add(fixtures["precision-page"], "same label 5 7 9 3 4 4 5 2\n")
	f.Add(fixtures["missing"], "")
	f.Add(fixtures["empty"], "same label 5 7 9 3 4 4 5 2\n ID USE/LIMIT RATE/SECS ADMIT HARDLIM RATELIM\n")
	seed, _ := json.Marshal(peerProbeVector(1))
	f.Add(seed, "")
	f.Fuzz(func(t *testing.T, data []byte, line string) {
		if len(data) > 8192 || len(line) > 8192 {
			return
		}
		_ = validRulePeerProbe(data, 1)
		_ = validRuleAdmissionProbe(data, 1)
		_, _ = ruleActiveLineage(data, 1, false)
		_, _ = ruleActiveLineage(data, 1, true)
		_ = ruleActivePF(data, ruleActiveActors{1, 2})
		v, e := decode(data)
		if e == nil {
			r, next, e := rulePage(v, "")
			if e == nil {
				encoded, e := json.Marshal(v)
				again, e2 := decode(encoded)
				r2, next2, e3 := rulePage(again, "")
				if e != nil || e2 != nil || e3 != nil || !reflect.DeepEqual(r, r2) || next != next2 {
					t.Fatal("accepted facts changed")
				}
			}
		}
		_, _ = ruleOracleLine([]byte(line), 1)
		if r, ok := ruleOracleText([]byte(line), 1); ok && !ruleBracket([]object{r}, []object{r}, []object{r}) {
			t.Fatal("accepted numeric oracle is inconsistent")
		}
	})
}

func TestLiveRuleFragmentAllowsOnlyOrderedRequestTime(t *testing.T) {
	full := []byte(`<html><main id="workspace">selected facts · View as of 2026-10-10 12:00:00.1 UTC</main></html>`)
	part := []byte(`<main id="workspace">selected facts · View as of 2026-10-10 12:00:00.2 UTC</main>`)
	if !ruleWorkspaceParity(full, part) || workspaceParity(full, part) {
		t.Fatal("request-time distinction")
	}
	if !ruleWorkspaceParity(full, []byte(strings.Replace(string(part), " UTC", " UTC · Collecting a new observation", 1))) {
		t.Fatal("per-request collection status")
	}
	for _, patch := range [][2]string{{"selected facts", "changed facts"}, {"00.2", "00.0"}, {"00.2", "31.0"}, {"2026-10-10", "2026-13-10"}, {"View as of", "Wrong time"}} {
		if ruleWorkspaceParity(full, []byte(strings.Replace(string(part), patch[0], patch[1], 1))) {
			t.Fatal("unrelated or invalid workspace change")
		}
	}
}

func TestNumberedRuleOracleAllowsOnlyKnownTrackingHeadings(t *testing.T) {
	headings := " ID      USE/LIMIT     RATE/SECS     ADMIT  HARDLIM  RATELIM\n ID      USE/ADDRS    LIMIT  RATE/SECS     ADMIT  ADDRLIM  HARDLIM  RATELIM\n"
	row := "same label 5 7 9 3 4 4 5 2\n"
	expected, _ := ruleOracleLine([]byte(row), 2)
	for _, text := range []string{row, row + headings, headings + row, "\n" + row + headings + "\n"} {
		actual, ok := ruleOracleText([]byte(text), 2)
		if !ok || !reflect.DeepEqual(actual, expected) {
			t.Fatal("native tracking headings changed oracle")
		}
	}
	for _, text := range []string{headings, row + row, row + "unexpected header\n", row + "42 1/100 0/1 0 0 0\n", strings.Repeat("\n", 17) + row, strings.Replace(row, "9", "10", 1) + headings} {
		if _, ok := ruleOracleText([]byte(text), 2); ok {
			t.Fatal("unrecognised or ambiguous native output")
		}
	}
}
