// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"time"
)

const resourceOracle = "/home/arxwall-conformance/resource-meter"

type resourceSample struct {
	identity                                 [2]uint64
	ids                                      [6]uint64
	pages, pageBytes, rss, user, system, cpu uint64
	child                                    uint64
}

func resourceFrame(data []byte) (resourceSample, bool) {
	return resourceFrameMode(data, false)
}
func childResourceFrame(data []byte) (resourceSample, bool) {
	return resourceFrameMode(data, true)
}
func resourceFrameMode(data []byte, children bool) (resourceSample, bool) {
	var s resourceSample
	fields, version, kind := 11, json.Number("1"), "independent-native-process-resources"
	if children {
		fields, version, kind = 12, json.Number("2"), "independent-native-process-and-reaped-child-resources"
	}
	if len(data) == 0 || len(data) > 4096 || data[len(data)-1] != '\n' {
		return s, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return s, false
	}
	v := object{}
	for d.More() {
		token, e := d.Token()
		key, ok := token.(string)
		if e != nil || !ok || len(v) >= fields {
			return s, false
		}
		if _, exists := v[key]; exists {
			return s, false
		}
		var value any
		if d.Decode(&value) != nil {
			return s, false
		}
		v[key] = value
	}
	last, e := d.Token()
	var extra any
	if e != nil || last != json.Delim('}') || d.Decode(&extra) != io.EOF || len(v) != fields || v["version"] != version || v["kind"] != kind || v["live"] != true {
		return s, false
	}
	number := func(value any, maximum uint64) (uint64, bool) {
		n, ok := value.(json.Number)
		if !ok {
			return 0, false
		}
		x, e := strconv.ParseUint(string(n), 10, 64)
		return x, e == nil && x <= maximum && strconv.FormatUint(x, 10) == string(n)
	}
	identity, ok := v["identity"].([]any)
	ids, valid := v["ids"].([]any)
	if !ok || !valid || len(identity) != 2 || len(ids) != 6 {
		return s, false
	}
	for i, value := range identity {
		n, ok := number(value, ^uint64(0))
		if !ok {
			return s, false
		}
		s.identity[i] = n
	}
	if s.identity[0] == 0 || s.identity[1] >= 1000000 {
		return s, false
	}
	for i, value := range ids {
		n, ok := number(value, 1<<32-1)
		if !ok {
			return s, false
		}
		s.ids[i] = n
	}
	for _, row := range []struct {
		key     string
		maximum uint64
		target  *uint64
	}{
		{"rss_pages", 1<<31 - 1, &s.pages}, {"page_bytes", 4096, &s.pageBytes}, {"rss_bytes", ^uint64(0), &s.rss},
		{"user_cpu_us", (1<<32)*1000000 - 1, &s.user}, {"system_cpu_us", (1<<32)*1000000 - 1, &s.system}, {"cpu_us", ^uint64(0), &s.cpu},
	} {
		n, ok := number(v[row.key], row.maximum)
		if !ok {
			return s, false
		}
		*row.target = n
	}
	if children {
		var valid bool
		s.child, valid = number(v["reaped_child_cpu_us"], (1<<32)*1000000-1)
		if !valid {
			return s, false
		}
	}
	return s, s.pages > 0 && s.pageBytes == 4096 && s.rss == s.pages*s.pageBytes && s.cpu == s.user+s.system
}
func resourcePair(a, b resourceSample, identity uint64) bool {
	if a.identity != b.identity || a.pageBytes != b.pageBytes || b.user < a.user || b.system < a.system || b.cpu < a.cpu || b.child < a.child {
		return false
	}
	for i := range a.ids {
		if a.ids[i] != identity || b.ids[i] != identity {
			return false
		}
	}
	return true
}
func (s *suite) resourceSamples(core, console *service, helper *pfHelper) bool {
	for _, owned := range []struct {
		pid      int
		identity uint64
	}{
		{core.cmd.Process.Pid, 32767}, {console.cmd.Process.Pid, 32767}, {helper.cmd.Process.Pid, 32766},
	} {
		data, ok := command(s.ctx, resourceOracle, strconv.Itoa(owned.pid))
		a, valid := resourceFrame(data)
		if !ok || !valid || waitHistoryPause(s.ctx, 100*time.Millisecond) != nil {
			return false
		}
		data, ok = command(s.ctx, resourceOracle, strconv.Itoa(owned.pid))
		b, valid := resourceFrame(data)
		if !ok || !valid || !resourcePair(a, b, owned.identity) {
			return false
		}
	}
	return true
}
