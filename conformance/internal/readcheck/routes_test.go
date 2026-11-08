// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const route4Text = "Routing tables\n\nInternet:\nDestination Gateway Flags Refs Use Mtu Prio Iface\ndefault 192.0.2.1 UGS 0 18446744073709551615 - 8 em0\n192.0.2/24 link#1 UC 1 2 1500L 4 em0\n192.0.2.5 00:01:02:03:04:05 UHLl 2 3 1500 1 em0\n"
const route6Text = "Routing tables\n\nInternet6:\nDestination Gateway Flags Refs Use Mtu Prio Iface\nfe80::%em0/64 link#1 UC 0 0 - 4 em0\n::ffff:0.0.0.0/96 ::1 UGR 0 0 - 8 lo0\n"

func routeExample(t *testing.T) object {
	t.Helper()
	v, e := decode(examples(t)["routes"])
	if e != nil {
		t.Fatal(e)
	}
	rows := `[ {"family":4,"destination":"0.0.0.0/0","destination_zone":"","gateway":"192.0.2.1","flags":"UGS","references":"18446744073709551615","uses":"9007199254740993","mtu":null,"mtu_locked":null,"priority":8,"interface":"em0"}, {"family":6,"destination":"fe80::/64","destination_zone":"em0","gateway":"link#1","flags":"UC","references":"0","uses":"2","mtu":1500,"mtu_locked":true,"priority":4,"interface":"em0"} ]`
	d := json.NewDecoder(strings.NewReader(rows))
	d.UseNumber()
	var items []any
	if d.Decode(&items) != nil {
		t.Fatal("independent route vectors")
	}
	obj(v["ipv4"])["count"], obj(v["ipv6"])["count"] = json.Number("1"), json.Number("1")
	obj(v["page"])["items"], obj(v["page"])["total"] = items, json.Number("2")
	return v
}
func routeRows(v object) []object {
	items := obj(v["page"])["items"].([]any)
	rows := []object{}
	for _, item := range items {
		rows = append(rows, obj(item))
	}
	return rows
}

func TestIndependentRouteUtilityTopology(t *testing.T) {
	four, ok := routeOracle([]byte(route4Text), 4)
	want4 := []routeTopology{
		{4, "0.0.0.0/0", "", "192.0.2.1", "UGS", "em0", "-", false, 8},
		{4, "192.0.2.0/24", "", "link#1", "UC", "em0", "1500", true, 4},
		{4, "192.0.2.5/32", "", "00:01:02:03:04:05", "UHLl", "em0", "1500", false, 1},
	}
	if !ok || !reflect.DeepEqual(four, want4) {
		t.Fatal("default, abbreviated network, host, link, MAC or MTU identity")
	}
	six, ok := routeOracle([]byte(route6Text), 6)
	want6 := []routeTopology{
		{6, "fe80::/64", "em0", "link#1", "UC", "em0", "-", false, 4},
		{6, "::ffff:0.0.0.0/96", "", "::1", "UGR", "lo0", "-", false, 8},
	}
	if !ok || !reflect.DeepEqual(six, want6) {
		t.Fatal("scoped/mapped IPv6 topology")
	}
	for _, family := range []int{4, 6} {
		empty, ok := routeOracle([]byte("Routing tables\n\n"), family)
		if !ok || empty == nil || len(empty) != 0 {
			t.Fatal("genuine empty is distinct from malformed/missing")
		}
	}
	changed := strings.Replace(route4Text, "0 18446744073709551615", "9 9007199254740993", 1)
	after, ok := routeOracle([]byte(changed), 4)
	if !ok || !reflect.DeepEqual(four, after) {
		t.Fatal("mutable Refs/Use must not change topology")
	}
}

func TestRouteUtilityRefusesMalformedWholeTables(t *testing.T) {
	for _, data := range []string{
		"", "Routing tables", "Internet:\n", "Routing tables\nInternet:\n",
		strings.Replace(route4Text, "Internet:", "Internet6:", 1),
		strings.Replace(route4Text, "Refs Use", "Use Refs", 1),
		strings.Replace(route4Text, "192.0.2/24", "192.0.2.1/24", 1),
		strings.Replace(route4Text, "192.0.2/24", "192.0.2/33", 1),
		strings.Replace(route4Text, "192.0.2/24", "192.0.2/024", 1),
		strings.Replace(route4Text, "192.0.2.5", "192.0.2", 1),
		strings.Replace(route4Text, "link#1", "link#0", 1),
		strings.Replace(route4Text, "192.0.2.1", "gateway.example", 1),
		strings.Replace(route4Text, "UGS", "UGX", 1),
		strings.Replace(route4Text, "18446744073709551615", "18446744073709551616", 1),
		strings.Replace(route4Text, "1500L", "0L", 1),
		strings.Replace(route4Text, "1500L", "1500LL", 1),
		strings.Replace(route4Text, "8 em0", "256 em0", 1),
		strings.Replace(route4Text, "8 em0", "8 em/0", 1),
		route4Text + "unexpected\n", strings.TrimSuffix(route4Text, "\n"),
		route4Text + strings.Repeat("x", 8192) + "\n", route4Text + "\x00\n",
		route4Text + "\xff\n", strings.Repeat(route4Text, 40000),
	} {
		if rows, ok := routeOracle([]byte(data), 4); ok || rows != nil {
			t.Fatal("invalid native output returned complete or prefix facts")
		}
	}
	for _, data := range []string{strings.Replace(route6Text, "%em0", "%bad/zone", 1), strings.Replace(route6Text, "::ffff:0.0.0.0/96", "192.0.2.0/24", 1)} {
		if _, ok := routeOracle([]byte(data), 6); ok {
			t.Fatal("invalid IPv6 family/zone")
		}
	}
	header := "Routing tables\nInternet:\nDestination Gateway Flags Refs Use Mtu Prio Iface\n"
	line := "192.0.2/24 link#1 UC 0 0 - 4 em0\n"
	if rows, ok := routeOracle([]byte(header+strings.Repeat(line, 4096)), 4); !ok || len(rows) != 4096 {
		t.Fatal("bounded duplicate/multipath rows lost")
	}
	if rows, ok := routeOracle([]byte(header+strings.Repeat(line, 4097)), 4); ok || rows != nil {
		t.Fatal("row cap")
	}
}

func TestRouteTopologyRejectsChangedFieldsAndMultiplicity(t *testing.T) {
	v := routeExample(t)
	rows := routeRows(v)
	before := []routeTopology{{4, "0.0.0.0/0", "", "192.0.2.1", "UGS", "em0", "-", false, 8}, {6, "fe80::/64", "em0", "link#1", "UC", "em0", "1500", true, 4}}
	if !routeMatch(before, before, rows) {
		t.Fatal("literal dual-stack topology")
	}
	for key, bad := range map[string]any{
		"family": json.Number("4"), "destination": "fe80:1::/64", "destination_zone": "em1", "gateway": "link#2", "flags": "UG", "interface": "em1", "mtu": json.Number("1400"), "mtu_locked": nil, "priority": json.Number("5"),
	} {
		mutated := routeRows(routeExample(t))
		mutated[1][key] = bad
		if routeMatch(before, before, mutated) {
			t.Fatal("changed topology field", key)
		}
	}
	for key := range rows[1] {
		mutated := routeRows(routeExample(t))
		delete(mutated[1], key)
		if _, ok := publicRoute(mutated[1]); ok {
			t.Fatal("missing field", key)
		}
	}
	for _, bad := range []any{json.Number("0"), "01", "18446744073709551616", nil} {
		mutated := routeRows(routeExample(t))
		mutated[1]["uses"] = bad
		if routeMatch(before, before, mutated) {
			t.Fatal("malformed dynamic integer")
		}
	}
	changed := append([]routeTopology{}, before...)
	changed[1].Priority++
	if routeMatch(before, changed, rows) || routeMatch(before, before, rows[:1]) || routeMatch(before, before, []object{rows[1], rows[0]}) || routeMatch(before, before, []object{rows[0], rows[0]}) {
		t.Fatal("unstable, omitted, reordered or substituted rows")
	}
	if !routeMatch([]routeTopology{before[0], before[0]}, []routeTopology{before[0], before[0]}, []object{rows[0], rows[0]}) {
		t.Fatal("valid multiplicity collapsed")
	}
	mutated := routeRows(routeExample(t))
	mutated[0]["references"], mutated[0]["uses"] = "0", "0"
	if !routeMatch(before, before, mutated) {
		t.Fatal("native topology includes mutable accounting")
	}
}

const routeHTMLRows = `<tr><th scope="row">IPv4</th><td class="mono">0.0.0.0/0</td><td class="mono">192.0.2.1</td><td class="mono">em0</td><td class="mono">UGS</td><td>Unknown</td><td class="mono">18446744073709551615</td><td class="mono">9007199254740993</td></tr><tr><th scope="row">IPv6</th><td class="mono">fe80::/64 (em0)</td><td class="mono">link#1</td><td class="mono">em0</td><td class="mono">UC</td><td>1500</td><td class="mono">0</td><td class="mono">2</td></tr>`

func routeDocument(rows string) []byte {
	return []byte(`<main><p>Observation <code>01000000000000000000000000000000.1</code></p><div class="table-scroll" role="region" aria-label="Route inventory" tabindex="0"><table><tbody>` + rows + `</tbody></table></div></main>`)
}
func TestRouteHTMLChecksEveryCellInItsOwnRow(t *testing.T) {
	v := routeExample(t)
	if !routeHTML(routeDocument(routeHTMLRows), v) {
		t.Fatal("independent literal route table")
	}
	for _, wrong := range []string{
		strings.Replace(routeHTMLRows, "IPv6", "IPv4", 1), strings.Replace(routeHTMLRows, "fe80::/64 (em0)", "fe80::/64", 1),
		strings.Replace(routeHTMLRows, "link#1", "192.0.2.1", 1), strings.Replace(routeHTMLRows, ">UC<", ">UGS<", 1),
		strings.Replace(routeHTMLRows, ">1500<", ">Unknown<", 1), strings.Replace(routeHTMLRows, ">2<", ">9007199254740993<", 1),
		strings.Replace(routeHTMLRows, ">0<", ">18446744073709551615<", 1), strings.Replace(routeHTMLRows, "em0</td>", "em1</td>", 1),
		strings.Replace(routeHTMLRows, "</tbody>", "", 1) + `<tr><td>extra</td></tr>`,
		strings.Replace(routeHTMLRows, "192.0.2.1", "<span>192.0.2.1</span>", 1),
	} {
		if routeHTML(routeDocument(wrong), v) {
			t.Fatal("row/cell substitution accepted")
		}
	}
	parts := strings.SplitAfter(routeHTMLRows, "</tr>")
	for _, wrong := range []string{parts[0], parts[0] + parts[0], parts[1] + parts[0], routeHTMLRows + parts[1]} {
		if routeHTML(routeDocument(wrong), v) {
			t.Fatal("missing/duplicated/swapped/extra row")
		}
	}
	if routeHTML(append(routeDocument(routeHTMLRows), routeDocument(routeHTMLRows)...), v) {
		t.Fatal("duplicate table")
	}
}

func TestRoutePinnedPublicPageParityRetainsFactsAndTimes(t *testing.T) {
	a, b := routeExample(t), routeExample(t)
	obj(b["observation"])["as_of"] = "2026-10-08T00:00:01Z"
	obj(b["observation"])["collecting"] = true
	if !sameRoutePage(a, b) {
		t.Fatal("view time/collecting must not replace selected facts")
	}
	for _, mutate := range []func(object){
		func(v object) { routeRows(v)[1]["uses"] = "0" },
		func(v object) { routeRows(v)[0]["references"] = "0" },
		func(v object) { obj(v["ipv4"])["count"] = json.Number("0"); obj(v["ipv6"])["count"] = json.Number("2") },
		func(v object) { obj(v["ipv6"])["facts_completed"] = "2026-10-08T00:00:01Z" },
		func(v object) { obj(v["ipv6"])["state"] = "stale" },
		func(v object) { obj(v["ipv6"])["state"] = "missing"; obj(v["ipv6"])["count"] = nil },
		func(v object) { v["complete"] = false },
		func(v object) { obj(v["observation"])["generation"] = "01000000000000000000000000000000.2" },
		func(v object) { obj(v["page"])["items"] = nil },
	} {
		v := routeExample(t)
		mutate(v)
		if sameRoutePage(a, v) {
			t.Fatal("changed/partial/missing selected facts accepted")
		}
	}
}

func FuzzRouteOracleAndPublicTopology(f *testing.F) {
	for _, seed := range []string{route4Text, route6Text, "Routing tables\n", "Routing tables\nInternet:\n", `{ "version":1, "page":{"items":[{}]} }`, `{"version":1,"row":{"family":6,"destination":"fe80::/64","destination_zone":"em0","gateway":"link#1","flags":"UC","references":"18446744073709551615","uses":"0","mtu":1500,"mtu_locked":true,"priority":4,"interface":"em0"}}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, family := range []int{4, 6} {
			rows, ok := routeOracle(data, family)
			if ok && len(rows) > 4096 || !ok && rows != nil {
				t.Fatal("bounds or prefix facts on refusal")
			}
		}
		if v, e := decode(data); e == nil {
			if row := obj(v["row"]); row != nil {
				_, _ = publicRoute(row)
			}
			if rows, _, e := page(v, "routes", generation(v)); e == nil {
				for _, row := range rows {
					_, _ = publicRoute(row)
				}
				_ = routeHTML(data, v)
			}
		}
	})
}
