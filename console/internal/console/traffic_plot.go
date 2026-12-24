// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"encoding/json"
	"html"
	"time"
)

// Exact facts stay strings. Only coordinates relative to the requested start
// and approximate drawing heights cross into floating point.
type plotInterval struct {
	LeftGeneration  string  `json:"left_generation"`
	RightGeneration string  `json:"right_generation"`
	LeftCompleted   string  `json:"left_completed"`
	RightCompleted  string  `json:"right_completed"`
	ReceivedDelta   string  `json:"received_delta"`
	SentDelta       string  `json:"sent_delta"`
	Elapsed         string  `json:"elapsed_ns"`
	ReceiveRate     string  `json:"receive_rate"`
	SendRate        string  `json:"send_rate"`
	X1              float64 `json:"x1"`
	X2              float64 `json:"x2"`
	ReceiveY        float64 `json:"receive_y"`
	SendY           float64 `json:"send_y"`
	Included        bool    `json:"included"`
}
type plotWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}
type plotSummary struct {
	Count       int     `json:"count"`
	Boundary    int     `json:"boundary_exclusions"`
	Unavailable int     `json:"unavailable_frames"`
	Received    string  `json:"received_delta"`
	Sent        string  `json:"sent_delta"`
	Elapsed     string  `json:"elapsed_ns"`
	Covered     string  `json:"covered_ns"`
	Uncovered   string  `json:"uncovered_ns"`
	ReceiveRate *string `json:"receive_rate"`
	SendRate    *string `json:"send_rate"`
}
type plotData struct {
	Version    int            `json:"version"`
	Interface  string         `json:"interface"`
	Generation string         `json:"generation"`
	Origin     string         `json:"origin"`
	Requested  plotWindow     `json:"requested"`
	Available  plotWindow     `json:"available"`
	Summary    plotSummary    `json:"summary"`
	Span       float64        `json:"span"`
	Intervals  []plotInterval `json:"intervals"`
}

func utcStamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func (c *trafficChart) plotJSON(generation string) string {
	if len(c.Rows) > 360 || len(c.Intervals) == 0 || len(c.Intervals) > 359 || c.Span <= 0 || c.Span > 3600 || generation == "" {
		return ""
	}
	s := c.Summary
	summary := plotSummary{
		Count: s.Count, Boundary: c.BoundaryExclusions, Unavailable: c.UnavailableFrames,
		Received: s.Received, Sent: s.Sent, Elapsed: s.Elapsed,
		Covered: c.Covered, Uncovered: c.Uncovered,
	}
	if s.Count > 0 && len(c.Segments) == 1 {
		summary.ReceiveRate = &s.ReceivedRate
		summary.SendRate = &s.SentRate
	}
	data := plotData{
		Version: 1, Interface: c.Interface, Generation: generation, Origin: c.StartInput,
		Requested: plotWindow{c.StartInput, c.EndInput}, Available: c.Available,
		Summary: summary, Span: c.Span, Intervals: make([]plotInterval, 0, len(c.Intervals)),
	}
	for _, interval := range c.Intervals {
		p := interval.Plot
		if p.X1 < 0 || p.X1 >= p.X2 || p.X2 > c.Span {
			return ""
		}
		data.Intervals = append(data.Intervals, p)
	}
	raw, err := json.Marshal(data)
	if err != nil || len(raw) > 256<<10 || len(html.EscapeString(string(raw))) > 512<<10 {
		return ""
	}
	return string(raw)
}
