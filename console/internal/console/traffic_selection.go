// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"net/url"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type trafficSelection struct {
	Start, End time.Time
	Interval   string
	HasWindow  bool
}

// Presentation selectors stay in Console, after bounded validation and before
// the one public history read. Core receives only interface and generation.
func trafficQuery(raw string) (url.Values, trafficSelection, error) {
	var selection trafficSelection
	if len(raw) > 512 {
		return nil, selection, backend.ErrQuery
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q.Encode()) > 512 {
		return nil, selection, backend.ErrQuery
	}
	for key, values := range q {
		if len(values) != 1 {
			return nil, selection, backend.ErrQuery
		}
		switch key {
		case "interface", "generation", "start", "end", "interval":
		default:
			return nil, selection, backend.ErrQuery
		}
	}
	if q.Has("start") != q.Has("end") {
		return nil, selection, backend.ErrQuery
	}
	if q.Has("start") {
		selection.HasWindow = true
		parse := func(value string) (time.Time, error) {
			t, e := time.Parse(time.RFC3339Nano, value)
			if e != nil || len(value) > 30 || t.UTC().Format(time.RFC3339Nano) != value {
				return time.Time{}, backend.ErrQuery
			}
			return t, nil
		}
		selection.Start, err = parse(q.Get("start"))
		if err != nil {
			return nil, selection, err
		}
		selection.End, err = parse(q.Get("end"))
		if err != nil || !selection.Start.Before(selection.End) || selection.End.Sub(selection.Start) > time.Hour {
			return nil, selection, backend.ErrQuery
		}
	}
	if q.Has("interval") {
		if !backend.Generation(q.Get("interval")) {
			return nil, selection, backend.ErrQuery
		}
		selection.Interval = q.Get("interval")
	}
	public := url.Values{}
	for _, key := range []string{"interface", "generation"} {
		if q.Has(key) {
			public[key] = q[key]
		}
	}
	public, err = backend.HistoryQuery(public.Encode())
	return public, selection, err
}

func trafficLink(q url.Values) (string, error) {
	encoded := q.Encode()
	if len(encoded) > 512 {
		return "", backend.ErrQuery
	}
	return "/traffic?" + encoded, nil
}
