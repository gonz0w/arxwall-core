// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"html"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var summaryPairRE = regexp.MustCompile(`<dt>([^<]+)</dt><dd(?: [^>]*)?>([^<]*)</dd>`)

func summaryFields(fragment string) map[string]string {
	fields := map[string]string{}
	for _, m := range summaryPairRE.FindAllStringSubmatch(fragment, -1) {
		if _, exists := fields[m[1]]; exists {
			return nil
		}
		fields[m[1]] = html.UnescapeString(m[2])
	}
	return fields
}

// This oracle uses quotient/remainder rounding and partitioned endpoint
// coverage, independently of Console's rational formatting and union merge.
func trafficSummaryHTML(data []byte, v object, start, end time.Time) bool {
	points, err := history(v, text(obj(v["history"])["interface"]), generation(v))
	if err != nil {
		return false
	}
	if start.IsZero() && end.IsZero() {
		start, end = timeValue(points[0]["counter_completed"]), timeValue(points[0]["counter_completed"])
		for _, p := range points {
			at := timeValue(p["counter_completed"])
			if at.Before(start) {
				start = at
			}
			if at.After(end) {
				end = at
			}
		}
	}
	groups := map[int][]object{}
	var order []int
	group := 0
	count, boundary, unavailable := 0, 0, 0
	rx, tx, ns := new(big.Int), new(big.Int), new(big.Int)
	var intervals [][2]time.Time
	var endpoints []time.Time
	groupIntervals := map[int][][2]time.Time{}
	var peakRx, peakTx object
	greater := func(a, b object, key string) bool {
		if b == nil {
			return true
		}
		ax, _ := new(big.Int).SetString(text(a[key]), 10)
		bn, _ := new(big.Int).SetString(text(b["elapsed_ns"]), 10)
		bx, _ := new(big.Int).SetString(text(b[key]), 10)
		an, _ := new(big.Int).SetString(text(a["elapsed_ns"]), 10)
		return ax.Mul(ax, bn).Cmp(bx.Mul(bx, an)) > 0
	}
	for i, p := range points {
		at := timeValue(p["counter_completed"])
		if i == 0 || !sameClues(points[i-1]["identity"], p["identity"]) {
			group++
		}
		eligible := i > 0 && continuousPair(points[i-1], p)
		if !eligible {
			if !at.Before(start) && !at.After(end) {
				unavailable++
			}
			continue
		}
		left := timeValue(points[i-1]["counter_completed"])
		if left.Before(start) || at.After(end) {
			if left.Before(end) && at.After(start) {
				boundary++
			}
			continue
		}
		d := obj(p["delta"])
		count++
		for key, target := range map[string]*big.Int{"received_bytes": rx, "sent_bytes": tx, "elapsed_ns": ns} {
			n, _ := new(big.Int).SetString(text(d[key]), 10)
			target.Add(target, n)
		}
		if greater(d, peakRx, "received_bytes") {
			peakRx = d
		}
		if greater(d, peakTx, "sent_bytes") {
			peakTx = d
		}
		if len(groups[group]) == 0 {
			order = append(order, group)
		}
		groups[group] = append(groups[group], d)
		intervals = append(intervals, [2]time.Time{left, at})
		groupIntervals[group] = append(groupIntervals[group], [2]time.Time{left, at})
		endpoints = append(endpoints, left, at)
	}
	sort.Slice(endpoints, func(i, j int) bool { return endpoints[i].Before(endpoints[j]) })
	coverage := time.Duration(0)
	for i := 1; i < len(endpoints); i++ {
		left, right := endpoints[i-1], endpoints[i]
		if !left.Before(right) {
			continue
		}
		for _, interval := range intervals {
			if !left.Before(interval[0]) && !right.After(interval[1]) {
				coverage += right.Sub(left)
				break
			}
		}
	}
	fields := map[string]string{
		"Whole valid intervals": strconv.Itoa(count), "Boundary intervals excluded": strconv.Itoa(boundary), "Frames without estimates in window": strconv.Itoa(unavailable),
		"Sum of included received deltas (bytes)": rx.String(), "Sum of included sent deltas (bytes)": tx.String(), "Summed interval duration (ns)": ns.String(),
		"Requested duration (ns)": strconv.FormatInt(int64(end.Sub(start)), 10), "Covered time, without overlap (ns)": strconv.FormatInt(int64(coverage), 10), "Uncovered time (ns)": strconv.FormatInt(int64(end.Sub(start)-coverage), 10),
		"Receive mean (B/s)": "Unavailable", "Send mean (B/s)": "Unavailable", "Peak receive interval mean (B/s)": "Unavailable", "Peak send interval mean (B/s)": "Unavailable",
	}
	if count > 0 && len(order) == 1 {
		fields["Receive mean (B/s)"] = roundedRate(rx.String(), ns.String())
		fields["Send mean (B/s)"] = roundedRate(tx.String(), ns.String())
		fields["Peak receive interval mean (B/s)"] = roundedRate(text(peakRx["received_bytes"]), text(peakRx["elapsed_ns"]))
		fields["Peak send interval mean (B/s)"] = roundedRate(text(peakTx["sent_bytes"]), text(peakTx["elapsed_ns"]))
	}
	body := string(data)
	at := strings.Index(body, `aria-label="Traffic window summary"`)
	if at < 0 {
		return false
	}
	section := body[at:]
	stop := strings.Index(section, `<section class="section"><h3>Identity segment`)
	if stop < 0 {
		stop = strings.Index(section, "</section>")
	}
	if stop < 0 {
		return false
	}
	got := summaryFields(section[:stop])
	if len(got) != len(fields) {
		return false
	}
	for k, value := range fields {
		if got[k] != value {
			return false
		}
	}
	if len(order) > 1 {
		if !strings.Contains(section, "A combined mean or peak is unavailable") {
			return false
		}
		for _, id := range order {
			at := strings.Index(section, "<h3>Identity segment "+strconv.Itoa(id)+"</h3>")
			if at < 0 {
				return false
			}
			sub := section[at:]
			end := strings.Index(sub, "</section>")
			if end < 0 {
				return false
			}
			facts := summaryFields(sub[:end])
			a, b, n := new(big.Int), new(big.Int), new(big.Int)
			for _, d := range groups[id] {
				for k, target := range map[string]*big.Int{"received_bytes": a, "sent_bytes": b, "elapsed_ns": n} {
					x, _ := new(big.Int).SetString(text(d[k]), 10)
					target.Add(target, x)
				}
			}
			want := map[string]string{"Whole valid intervals": strconv.Itoa(len(groups[id])), "Received delta sum (bytes)": a.String(), "Sent delta sum (bytes)": b.String(), "Interval duration sum (ns)": n.String(), "Receive mean (B/s)": roundedRate(a.String(), n.String()), "Send mean (B/s)": roundedRate(b.String(), n.String())}
			want["Covered time (ns)"] = strconv.FormatInt(int64(partitionCoverage(groupIntervals[id])), 10)
			if len(facts) != len(want) {
				return false
			}
			for k, value := range want {
				if facts[k] != value {
					return false
				}
			}
		}
	}
	return true
}

func partitionCoverage(intervals [][2]time.Time) time.Duration {
	var endpoints []time.Time
	for _, pair := range intervals {
		endpoints = append(endpoints, pair[0], pair[1])
	}
	sort.Slice(endpoints, func(i, j int) bool { return endpoints[i].Before(endpoints[j]) })
	covered := time.Duration(0)
	for i := 1; i < len(endpoints); i++ {
		a, b := endpoints[i-1], endpoints[i]
		if !a.Before(b) {
			continue
		}
		for _, pair := range intervals {
			if !a.Before(pair[0]) && !b.After(pair[1]) {
				covered += b.Sub(a)
				break
			}
		}
	}
	return covered
}

// Inspect ordinary controls independently; only Load current discards the pin.
func trafficLinksHTML(data []byte, v object, selectors url.Values) bool {
	body := string(data)
	reset := url.Values{"interface": {text(obj(v["history"])["interface"])}, "generation": {generation(v)}}
	reload := url.Values{}
	for k, values := range reset {
		reload[k] = values
	}
	for k, values := range selectors {
		reload[k] = values
	}
	resetLink := html.EscapeString("/traffic?" + reset.Encode())
	reloadLink := html.EscapeString("/traffic?" + reload.Encode())
	currentLink := html.EscapeString("/traffic?" + url.Values{"interface": {reset.Get("interface")}}.Encode())
	return strings.Contains(body, `id="reload-view" class="secondary" href="`+reloadLink+`" hx-get="`+reloadLink+`"`) &&
		strings.Contains(body, `href="`+resetLink+`">Reset window and source selection</a>`) &&
		strings.Contains(body, `href="`+currentLink+`">Load current observation</a>`) &&
		strings.Contains(body, `name="generation" value="`+html.EscapeString(generation(v))+`"`)
}
