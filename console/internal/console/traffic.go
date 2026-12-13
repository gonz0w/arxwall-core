// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"math/big"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type trafficRow struct {
	Sample                     backend.Sample
	ReceivedRate, SentRate     string
	Estimated                  bool
	Scope, Detail, DetailLabel string
	Previous                   *backend.Sample
}
type trafficInterval struct {
	Plot                     plotInterval
	X1, X2, ReceivedY, SentY string
	Description              string
}
type trafficSummary struct {
	Count                                          int
	Received, Sent, Elapsed                        string
	ReceivedRate, SentRate, ReceivedPeak, SentPeak string
}
type trafficSegment struct {
	Number   int
	Identity *backend.Identity
	Summary  trafficSummary
	Covered  string
}
type trafficChart struct {
	Data                                               string
	Span                                               float64
	Available                                          plotWindow
	Interface, Start, End, Maximum                     string
	AvailableStart, AvailableEnd, StartInput, EndInput string
	Reload, Reset                                      string
	Rows                                               []trafficRow
	Intervals                                          []trafficInterval
	Gaps, BoundaryExclusions, UnavailableFrames        int
	Summary                                            trafficSummary
	Segments                                           []trafficSegment
	Covered, Uncovered, Duration                       string
	Selection                                          *trafficRow
	WindowAvailable                                    bool
}

type timeInterval struct{ start, end time.Time }
type trafficTotals struct {
	rx, tx, elapsed big.Int
	rxPeak, txPeak  big.Rat
	count           int
}

func (t *trafficTotals) add(s backend.Sample) {
	rx, _ := new(big.Int).SetString(s.Delta.Received, 10)
	tx, _ := new(big.Int).SetString(s.Delta.Sent, 10)
	ns, _ := new(big.Int).SetString(s.Delta.Elapsed, 10)
	t.rx.Add(&t.rx, rx)
	t.tx.Add(&t.tx, tx)
	t.elapsed.Add(&t.elapsed, ns)
	t.count++
	if r := rate(s.Delta.Received, s.Delta.Elapsed); r.Cmp(&t.rxPeak) > 0 {
		t.rxPeak.Set(r)
	}
	if r := rate(s.Delta.Sent, s.Delta.Elapsed); r.Cmp(&t.txPeak) > 0 {
		t.txPeak.Set(r)
	}
}
func (t *trafficTotals) summary() trafficSummary {
	s := trafficSummary{Count: t.count, Received: t.rx.String(), Sent: t.tx.String(), Elapsed: t.elapsed.String(), ReceivedRate: "Unavailable", SentRate: "Unavailable", ReceivedPeak: "Unavailable", SentPeak: "Unavailable"}
	if t.elapsed.Sign() > 0 {
		s.ReceivedRate = rate(s.Received, s.Elapsed).FloatString(2)
		s.SentRate = rate(s.Sent, s.Elapsed).FloatString(2)
		s.ReceivedPeak = t.rxPeak.FloatString(2)
		s.SentPeak = t.txPeak.FloatString(2)
	}
	return s
}
func rate(bytes, elapsed string) *big.Rat {
	b, _ := new(big.Int).SetString(bytes, 10)
	n, _ := new(big.Int).SetString(elapsed, 10)
	b.Mul(b, big.NewInt(1_000_000_000))
	return new(big.Rat).SetFrac(b, n)
}
func coordinate(n float64) string  { return strconv.FormatFloat(n, 'f', 2, 64) }
func chartTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.999999999 UTC") }
func sameTrafficIdentity(a, b *backend.Identity) bool {
	return a != nil && b != nil && a.Index != nil && b.Index != nil && a.MTU != nil && b.MTU != nil && a.Domain != nil && b.Domain != nil && a.Flags != nil && b.Flags != nil && *a.Index == *b.Index && *a.MTU == *b.MTU && *a.Domain == *b.Domain && *a.Flags == *b.Flags
}

// Coverage counts the union of whole eligible intervals, even when wall-clock
// periods overlap after a discontinuity. Generation/source order stays intact.
func coveredTime(intervals []timeInterval) time.Duration {
	if len(intervals) == 0 {
		return 0
	}
	sort.Slice(intervals, func(i, j int) bool { return intervals[i].start.Before(intervals[j].start) })
	current := intervals[0]
	total := time.Duration(0)
	for _, next := range intervals[1:] {
		if next.start.After(current.end) {
			total += current.end.Sub(current.start)
			current = next
		} else if next.end.After(current.end) {
			current.end = next.end
		}
	}
	return total + current.end.Sub(current.start)
}
func buildTrafficChart(h *backend.History) *trafficChart {
	c, _ := selectedTrafficChart(h, trafficSelection{}, nil)
	return c
}
func selectedTrafficChart(h *backend.History, selection trafficSelection, q url.Values) (*trafficChart, error) {
	c := &trafficChart{Interface: h.Interface}
	if len(h.Samples) == 0 {
		return c, nil
	}
	availableStart, availableEnd := h.Samples[0].CounterCompleted, h.Samples[0].CounterCompleted
	for _, s := range h.Samples {
		if s.CounterCompleted.Before(availableStart) {
			availableStart = s.CounterCompleted
		}
		if s.CounterCompleted.After(availableEnd) {
			availableEnd = s.CounterCompleted
		}
	}
	c.WindowAvailable = availableStart.Before(availableEnd)
	start, end := availableStart, availableEnd
	if selection.HasWindow {
		start, end = selection.Start, selection.End
		if start.Before(availableStart) || end.After(availableEnd) {
			return nil, backend.Failure{Code: "window_unavailable"}
		}
	}
	c.Start, c.End = chartTime(start), chartTime(end)
	c.StartInput, c.EndInput = start.UTC().Format(time.RFC3339Nano), end.UTC().Format(time.RFC3339Nano)
	c.AvailableStart, c.AvailableEnd = chartTime(availableStart), chartTime(availableEnd)
	links := url.Values{"interface": {h.Interface}}
	if q != nil {
		for k, v := range q {
			links[k] = append([]string(nil), v...)
		}
		if selection.HasWindow {
			links.Set("start", c.StartInput)
			links.Set("end", c.EndInput)
		}
		if selection.Interval != "" {
			links.Set("interval", selection.Interval)
		}
		var err error
		c.Reload, err = trafficLink(links)
		if err != nil {
			return nil, err
		}
		c.Reset, err = trafficLink(url.Values{"interface": {q.Get("interface")}, "generation": {q.Get("generation")}})
		if err != nil {
			return nil, err
		}
	}
	maximum := 1.0
	totals := &trafficTotals{}
	var coverage []timeInterval
	segmentCoverage := map[int][]timeInterval{}
	segment := 0
	var current *trafficTotals
	for i, s := range h.Samples {
		inside := !s.CounterCompleted.Before(start) && !s.CounterCompleted.After(end)
		row := trafficRow{Sample: s, ReceivedRate: "Unavailable", SentRate: "Unavailable", Scope: "Outside selected window", DetailLabel: "Inspect source without window"}
		if inside {
			row.Scope = "In window; rate unavailable"
			row.DetailLabel = "Inspect source interval"
		}
		if i > 0 {
			previous := h.Samples[i-1]
			row.Previous = &previous
		}
		if i == 0 || !sameTrafficIdentity(h.Samples[i-1].Identity, s.Identity) {
			segment++
			current = nil
		}
		if i > 0 && backend.RateInterval(h.Samples[i-1], s) {
			row.Estimated = true
			rx, tx := rate(s.Delta.Received, s.Delta.Elapsed), rate(s.Delta.Sent, s.Delta.Elapsed)
			row.ReceivedRate, row.SentRate = rx.FloatString(2), tx.FloatString(2)
			left, right := h.Samples[i-1].CounterCompleted, s.CounterCompleted
			whole := !left.Before(start) && !right.After(end)
			intersects := left.Before(end) && right.After(start)
			if whole {
				row.Scope = "Included whole interval"
				totals.add(s)
				coverage = append(coverage, timeInterval{left, right})
				if current == nil {
					current = &trafficTotals{}
					c.Segments = append(c.Segments, trafficSegment{Number: segment, Identity: s.Identity})
				}
				current.add(s)
				index := len(c.Segments) - 1
				segmentCoverage[index] = append(segmentCoverage[index], timeInterval{left, right})
				c.Segments[len(c.Segments)-1].Summary = current.summary()
			} else if intersects {
				c.BoundaryExclusions++
				row.Scope = "Partial boundary interval; excluded from summary"
			}
			if intersects {
				a, _ := rx.Float64()
				b, _ := tx.Float64()
				if a > maximum {
					maximum = a
				}
				if b > maximum {
					maximum = b
				}
			}
		} else {
			c.Gaps++
			if inside {
				c.UnavailableFrames++
			}
		}
		if q != nil {
			detail := url.Values{}
			for k, v := range links {
				detail[k] = append([]string(nil), v...)
			}
			detail.Set("interval", s.Generation)
			if !inside {
				detail.Del("start")
				detail.Del("end")
			}
			var err error
			row.Detail, err = trafficLink(detail)
			if err != nil {
				return nil, err
			}
		}
		c.Rows = append(c.Rows, row)
		if s.Generation == selection.Interval {
			if !inside {
				return nil, backend.Failure{Code: "interval_unavailable"}
			}
			selected := row
			c.Selection = &selected
		}
	}
	if selection.Interval != "" && c.Selection == nil {
		return nil, backend.Failure{Code: "interval_unavailable"}
	}
	for index := range c.Segments {
		c.Segments[index].Covered = strconv.FormatInt(int64(coveredTime(segmentCoverage[index])), 10)
	}
	c.Summary = totals.summary()
	if len(c.Segments) > 1 {
		c.Summary.ReceivedRate, c.Summary.SentRate = "Unavailable", "Unavailable"
		c.Summary.ReceivedPeak, c.Summary.SentPeak = "Unavailable", "Unavailable"
	}
	covered := coveredTime(coverage)
	duration := end.Sub(start)
	c.Covered = strconv.FormatInt(int64(covered), 10)
	c.Uncovered = strconv.FormatInt(int64(duration-covered), 10)
	c.Duration = strconv.FormatInt(int64(duration), 10)
	c.Maximum = rateScale(maximum)
	span := duration.Seconds()
	c.Span = span
	c.Available = plotWindow{utcStamp(availableStart), utcStamp(availableEnd)}
	if span <= 0 {
		return c, nil
	}
	for i, row := range c.Rows {
		if !row.Estimated {
			continue
		}
		left, right := h.Samples[i-1].CounterCompleted, row.Sample.CounterCompleted
		if !left.Before(end) || !right.After(start) {
			continue
		}
		clipped := left.Before(start) || right.After(end)
		if left.Before(start) {
			left = start
		}
		if right.After(end) {
			right = end
		}
		rx, _ := rate(row.Sample.Delta.Received, row.Sample.Delta.Elapsed).Float64()
		tx, _ := rate(row.Sample.Delta.Sent, row.Sample.Delta.Elapsed).Float64()
		description := chartTime(h.Samples[i-1].CounterCompleted) + " to " + chartTime(row.Sample.CounterCompleted) + ": receive " + row.ReceivedRate + " B/s; send " + row.SentRate + " B/s (estimated)"
		if clipped {
			description += "; clipped boundary, excluded from summary"
		}
		// Both renderers use this exact eligibility decision and clipped time range.
		p := plotInterval{
			LeftGeneration: row.Previous.Generation, RightGeneration: row.Sample.Generation,
			LeftCompleted: utcStamp(row.Previous.CounterCompleted), RightCompleted: utcStamp(row.Sample.CounterCompleted),
			ReceivedDelta: row.Sample.Delta.Received, SentDelta: row.Sample.Delta.Sent, Elapsed: row.Sample.Delta.Elapsed,
			ReceiveRate: row.ReceivedRate, SendRate: row.SentRate,
			X1: left.Sub(start).Seconds(), X2: right.Sub(start).Seconds(), ReceiveY: rx, SendY: tx, Included: !clipped,
		}
		c.Intervals = append(c.Intervals, trafficInterval{
			Plot: p, Description: description,
			X1: coordinate(65 + 640*p.X1/span), X2: coordinate(65 + 640*p.X2/span),
			ReceivedY: coordinate(230 - 190*rx/maximum), SentY: coordinate(230 - 190*tx/maximum),
		})
	}
	return c, nil
}
func rateScale(value float64) string {
	unit := "B/s"
	for _, candidate := range []string{"kB/s", "MB/s", "GB/s", "TB/s", "PB/s", "EB/s"} {
		if value < 1000 {
			break
		}
		value /= 1000
		unit = candidate
	}
	return strconv.FormatFloat(value, 'f', 2, 64) + " " + unit
}
