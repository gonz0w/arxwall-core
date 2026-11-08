// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"testing"
	"time"
)

const zeroWindowSummary = `<section aria-label="Traffic window summary"><dl>
<div><dt>Whole valid intervals</dt><dd>1</dd></div><div><dt>Receive mean (B/s)</dt><dd>0.00</dd></div><div><dt>Send mean (B/s)</dt><dd>0.00</dd></div><div><dt>Peak receive interval mean (B/s)</dt><dd>0.00</dd></div><div><dt>Peak send interval mean (B/s)</dt><dd>0.00</dd></div><div><dt>Boundary intervals excluded</dt><dd>0</dd></div><div><dt>Frames without estimates in window</dt><dd>1</dd></div><div><dt>Sum of included received deltas (bytes)</dt><dd>0</dd></div><div><dt>Sum of included sent deltas (bytes)</dt><dd>0</dd></div><div><dt>Summed interval duration (ns)</dt><dd>10000000000</dd></div><div><dt>Requested duration (ns)</dt><dd>10000000000</dd></div><div><dt>Covered time, without overlap (ns)</dt><dd>10000000000</dd></div><div><dt>Uncovered time (ns)</dt><dd>0</dd></div></dl></section>`

func TestIndependentWindowSummaryRejectsWrongEvidence(t *testing.T) {
	v := historyExample(t, "zero-delta")
	if !trafficSummaryHTML([]byte(zeroWindowSummary), v, time.Time{}, time.Time{}) {
		t.Fatal("literal zero summary")
	}
	for _, body := range []string{
		strings.Replace(zeroWindowSummary, "<dd>1</dd>", "<dd>2</dd>", 1),
		strings.Replace(zeroWindowSummary, "<dd>0.00</dd>", "<dd>0.01</dd>", 1),
		strings.Replace(zeroWindowSummary, "<dd>10000000000</dd>", "<dd>1</dd>", 1),
		strings.Replace(zeroWindowSummary, "Uncovered time (ns)</dt><dd>0", "Uncovered time (ns)</dt><dd>1", 1),
		strings.Replace(zeroWindowSummary, "</dl>", "<dt>Whole valid intervals</dt><dd>1</dd></dl>", 1),
	} {
		if trafficSummaryHTML([]byte(body), v, time.Time{}, time.Time{}) {
			t.Fatal("incorrect summary accepted")
		}
	}
	start := timeValue(obj(obj(v["history"])["samples"].([]any)[0])["counter_completed"])
	if trafficSummaryHTML([]byte(zeroWindowSummary), v, start.Add(time.Second), start.Add(9*time.Second)) {
		t.Fatal("partial interval counted as whole")
	}
}

func TestIndependentWeightedAndIdentityWindowLiterals(t *testing.T) {
	fixtures, err := fixtureDocuments("history-v1-examples.json")
	if err != nil {
		t.Fatal(err)
	}
	generated := ordinaryWindowFixtures(fixtures)
	weighted, err := decode(generated["ordinary-window-weighted"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = history(weighted, "em0", generation(weighted)); err != nil {
		t.Fatal("weighted envelope")
	}
	body := zeroWindowSummary
	for _, pair := range [][2]string{
		{"Whole valid intervals</dt><dd>1", "Whole valid intervals</dt><dd>2"},
		{"Receive mean (B/s)</dt><dd>0.00", "Receive mean (B/s)</dt><dd>2.33"},
		{"Send mean (B/s)</dt><dd>0.00", "Send mean (B/s)</dt><dd>2.67"},
		{"Peak receive interval mean (B/s)</dt><dd>0.00", "Peak receive interval mean (B/s)</dt><dd>3.00"},
		{"Peak send interval mean (B/s)</dt><dd>0.00", "Peak send interval mean (B/s)</dt><dd>3.00"},
		{"received deltas (bytes)</dt><dd>0", "received deltas (bytes)</dt><dd>70"},
		{"sent deltas (bytes)</dt><dd>0", "sent deltas (bytes)</dt><dd>80"},
	} {
		body = strings.Replace(body, pair[0], pair[1], 1)
	}
	body = strings.ReplaceAll(body, "10000000000", "30000000000")
	if !trafficSummaryHTML([]byte(body), weighted, time.Time{}, time.Time{}) {
		t.Fatal("duration-weighted literal summary")
	}
	if trafficSummaryHTML([]byte(strings.Replace(body, "2.33", "2.00", 1)), weighted, time.Time{}, time.Time{}) {
		t.Fatal("mean of means accepted")
	}
	identity, err := decode(generated["ordinary-window-identity-overlap"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = history(identity, "em0", generation(identity)); err != nil {
		t.Fatal("identity envelope")
	}
	pairs := [][2]string{
		{"Whole valid intervals", "2"}, {"Receive mean (B/s)", "Unavailable"}, {"Send mean (B/s)", "Unavailable"},
		{"Peak receive interval mean (B/s)", "Unavailable"}, {"Peak send interval mean (B/s)", "Unavailable"},
		{"Boundary intervals excluded", "0"}, {"Frames without estimates in window", "2"},
		{"Sum of included received deltas (bytes)", "36893488147419103230"}, {"Sum of included sent deltas (bytes)", "36893488147419103230"},
		{"Summed interval duration (ns)", "20000000000"}, {"Requested duration (ns)", "15000000000"},
		{"Covered time, without overlap (ns)", "15000000000"}, {"Uncovered time (ns)", "0"},
	}
	body = `<section aria-label="Traffic window summary"><dl>`
	for _, pair := range pairs {
		body += "<dt>" + pair[0] + "</dt><dd>" + pair[1] + "</dd>"
	}
	body += `</dl><p>A combined mean or peak is unavailable</p>`
	for _, id := range []string{"1", "2"} {
		body += `<section class="section"><h3>Identity segment ` + id + `</h3><dl><dt>Whole valid intervals</dt><dd>1</dd><dt>Received delta sum (bytes)</dt><dd>18446744073709551615</dd><dt>Sent delta sum (bytes)</dt><dd>18446744073709551615</dd><dt>Interval duration sum (ns)</dt><dd>10000000000</dd><dt>Covered time (ns)</dt><dd>10000000000</dd><dt>Receive mean (B/s)</dt><dd>1844674407370955161.50</dd><dt>Send mean (B/s)</dt><dd>1844674407370955161.50</dd></dl></section>`
	}
	body += "</section>"
	if !trafficSummaryHTML([]byte(body), identity, time.Time{}, time.Time{}) {
		t.Fatal("overflow/partitioned coverage literal")
	}
	if trafficSummaryHTML([]byte(strings.Replace(body, "Covered time, without overlap (ns)</dt><dd>15000000000", "Covered time, without overlap (ns)</dt><dd>20000000000", 1)), identity, time.Time{}, time.Time{}) {
		t.Fatal("overlapping coverage double counted")
	}
}
