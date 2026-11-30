// SPDX-License-Identifier: BSD-3-Clause
// Package readcheck tests public behavior without importing product packages.
package readcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

var errContract = errors.New("public contract assertion failed")

type object map[string]any

func decode(data []byte) (object, error) {
	if len(data) == 0 || len(data) > 2<<20 {
		return nil, errContract
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v object
	if d.Decode(&v) != nil || v == nil || v["version"] != json.Number("1") {
		return nil, errContract
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errContract
	}
	return v, nil
}
func obj(v any) object {
	switch m := v.(type) {
	case map[string]any:
		return m
	case object:
		return m
	}
	return nil
}
func text(v any) string { s, _ := v.(string); return s }
func integer(v any, max int) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(string(n))
	return i, err == nil && i >= 0 && i <= max && strconv.Itoa(i) == string(n)
}
func decimal(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && strconv.FormatUint(n, 10) == s
}
func validGeneration(s string) bool {
	p := strings.Split(s, ".")
	if len(p) != 2 || len(p[0]) != 32 || strings.Trim(p[0], "0123456789abcdef") != "" || p[0] == strings.Repeat("0", 32) {
		return false
	}
	n, err := strconv.ParseUint(p[1], 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == p[1]
}
func generation(v object) string { return text(obj(v["observation"])["generation"]) }
func timestamp(v any) bool       { _, err := time.Parse(time.RFC3339Nano, text(v)); return err == nil }
func section(v any) bool {
	s := obj(v)
	if s == nil || text(s["latest_status"]) == "" || !timestamp(s["attempt_started"]) || !timestamp(s["attempt_completed"]) {
		return false
	}
	for _, key := range []string{"facts_started", "facts_completed", "count"} {
		if _, ok := s[key]; !ok {
			return false
		}
	}
	switch text(s["state"]) {
	case "missing":
		return s["facts_started"] == nil && s["facts_completed"] == nil && s["count"] == nil
	case "ready", "stale":
		_, ok := integer(s["count"], 8192)
		return ok && timestamp(s["facts_started"]) && timestamp(s["facts_completed"])
	default:
		return false // This qualification profile requires known semantics.
	}
}
func observation(v object, selected string) bool {
	m := obj(v["observation"])
	if m == nil || !validGeneration(generation(v)) || selected != "" && generation(v) != selected {
		return false
	}
	if !timestamp(m["started"]) || !timestamp(m["completed"]) || !timestamp(m["as_of"]) {
		return false
	}
	_, collecting := m["collecting"].(bool)
	_, stopped := m["stopped"].(bool)
	return collecting && stopped && m["routing_table"] == json.Number("0")
}
func summary(v object) bool {
	if !observation(v, "") {
		return false
	}
	for _, key := range []string{"os", "interfaces", "counters", "ipv4_routes", "ipv6_routes"} {
		if !section(v[key]) {
			return false
		}
	}
	s := obj(v["os"])
	f, present := s["facts"]
	if !present {
		return false
	}
	if s["state"] == "missing" {
		return f == nil
	}
	m := obj(f)
	return m != nil && text(m["name"]) != "" && text(m["release"]) != "" && text(m["architecture"]) != ""
}

func page(v object, resource, selected string) ([]object, string, error) {
	if !observation(v, selected) {
		return nil, "", errContract
	}
	if resource == "routes" {
		if !section(v["ipv4"]) || !section(v["ipv6"]) {
			return nil, "", errContract
		}
		complete, ok := v["complete"].(bool)
		if !ok || complete != (obj(v["ipv4"])["count"] != nil && obj(v["ipv6"])["count"] != nil) {
			return nil, "", errContract
		}
	} else if !section(v["section"]) {
		return nil, "", errContract
	}
	p := obj(v["page"])
	if p == nil {
		return nil, "", errContract
	}
	offset, ok := integer(p["offset"], 8192)
	if !ok {
		return nil, "", errContract
	}
	limit, ok := integer(p["limit"], 500)
	if !ok || limit < 1 {
		return nil, "", errContract
	}
	for _, key := range []string{"total", "items", "next_cursor"} {
		if _, ok := p[key]; !ok {
			return nil, "", errContract
		}
	}
	known, expected := false, 0
	sections := []any{v["section"]}
	if resource == "routes" {
		sections = []any{v["ipv4"], v["ipv6"]}
	}
	for _, value := range sections {
		if count := obj(value)["count"]; count != nil {
			n, ok := integer(count, 8192)
			if !ok {
				return nil, "", errContract
			}
			known, expected = true, expected+n
		}
	}
	if p["total"] == nil {
		if known || p["items"] != nil || p["next_cursor"] != nil {
			return nil, "", errContract
		}
		return nil, "", nil
	}
	total, ok := integer(p["total"], 8192)
	if !ok || !known || total != expected {
		return nil, "", errContract
	}
	items, ok := p["items"].([]any)
	if !ok || len(items) > limit || offset+len(items) > total {
		return nil, "", errContract
	}
	rows := make([]object, 0, len(items))
	for _, item := range items {
		r := obj(item)
		if r == nil {
			return nil, "", errContract
		}
		switch resource {
		case "interfaces":
			_, index := integer(r["index"], 1<<31-1)
			_, flags := integer(r["flags"], 1<<32-1)
			_, domain := integer(r["routing_domain"], 1<<32-1)
			addresses, ok := r["addresses"].([]any)
			if text(r["name"]) == "" || !index || !flags || !domain || !ok {
				return nil, "", errContract
			}
			for _, a := range addresses {
				addr := obj(a)
				_, prefix := integer(addr["prefix_length"], 128)
				if text(addr["ip"]) == "" || !prefix {
					return nil, "", errContract
				}
			}
		case "counters":
			if text(r["name"]) == "" || !decimal(r["received_bytes"]) || !decimal(r["sent_bytes"]) {
				return nil, "", errContract
			}
		case "routes":
			if r["family"] != json.Number("4") && r["family"] != json.Number("6") || text(r["destination"]) == "" || !decimal(r["references"]) || !decimal(r["uses"]) {
				return nil, "", errContract
			}
		default:
			return nil, "", errContract
		}
		rows = append(rows, r)
	}
	next := ""
	if p["next_cursor"] != nil {
		next, ok = p["next_cursor"].(string)
		if !ok || next == "" || len(next) > 216 || offset+len(items) >= total {
			return nil, "", errContract
		}
	} else if offset+len(items) != total {
		return nil, "", errContract
	}
	return rows, next, nil
}
