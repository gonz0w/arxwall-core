// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"strings"
	"testing"
)

const resourceFixture = `{"version":1,"kind":"independent-native-process-resources","identity":[1700000000,1],"ids":[32767,32767,32767,32767,32767,32767],"rss_pages":100,"page_bytes":4096,"rss_bytes":409600,"user_cpu_us":100000,"system_cpu_us":2000,"cpu_us":102000,"live":true}` + "\n"

func childResourceFixture() string {
	return strings.Replace(strings.Replace(strings.Replace(resourceFixture, `"version":1`, `"version":2`, 1),
		`independent-native-process-resources`, `independent-native-process-and-reaped-child-resources`, 1),
		`"live":true`, `"reaped_child_cpu_us":200000,"live":true`, 1)
}

func TestChildResourceMeterSeparatesVersionedCompleteReapedCounter(t *testing.T) {
	fixture := childResourceFixture()
	a, ok := childResourceFrame([]byte(fixture))
	if !ok || a.cpu != 102000 || a.child != 200000 {
		t.Fatal("process and child CPU conflated")
	}
	if _, ok := resourceFrame([]byte(fixture)); ok {
		t.Fatal("v2 substituted for ordinary v1")
	}
	if _, ok := childResourceFrame([]byte(resourceFixture)); ok {
		t.Fatal("v1 absence fabricated zero children")
	}
	for _, value := range []string{"null", "false", "-1", "1e5", "1.0", "4294967296000000"} {
		bad := strings.Replace(fixture, `"reaped_child_cpu_us":200000`, `"reaped_child_cpu_us":`+value, 1)
		if _, ok := childResourceFrame([]byte(bad)); ok {
			t.Fatal("invalid child counter accepted", value)
		}
	}
	for _, bad := range []string{
		strings.Replace(fixture, `"reaped_child_cpu_us":200000,`, "", 1),
		strings.Replace(fixture, `"reaped_child_cpu_us":200000`, `"reaped_child_cpu_us":200000,"reaped_child_cpu_us":200000`, 1),
		strings.Replace(fixture, `"version":2`, `"version":1`, 1),
		strings.Replace(fixture, `"live":true`, `"live":true,"pid":42`, 1),
	} {
		if _, ok := childResourceFrame([]byte(bad)); ok {
			t.Fatal("incomplete, duplicate or relabelled frame accepted")
		}
	}
	b := a
	b.child++
	if !resourcePair(a, b, 32767) {
		t.Fatal("monotonic reaped CPU refused")
	}
	b.child = a.child - 1
	if resourcePair(a, b, 32767) {
		t.Fatal("decreasing reaped CPU accepted")
	}
	zero := strings.Replace(fixture, `"reaped_child_cpu_us":200000`, `"reaped_child_cpu_us":0`, 1)
	if v, ok := childResourceFrame([]byte(zero)); !ok || v.child != 0 {
		t.Fatal("complete zero lost")
	}
}

func TestResourceMeterRequiresExactTypedIdentityUnitsAndCounters(t *testing.T) {
	if _, ok := resourceFrame([]byte(resourceFixture)); !ok {
		t.Fatal("native-shaped resource sample refused")
	}
	for _, bad := range []string{
		strings.TrimSuffix(resourceFixture, "\n"), resourceFixture + resourceFixture,
		strings.Replace(resourceFixture, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(resourceFixture, `"version":1`, `"version":true`, 1),
		strings.Replace(resourceFixture, `"live":true`, `"live":1`, 1),
		strings.Replace(resourceFixture, `"live":true`, `"live":false`, 1),
		strings.Replace(resourceFixture, `"live":true`, `"live":true,"pid":41`, 1),
		strings.Replace(resourceFixture, `"identity":[1700000000,1]`, `"identity":[0,1]`, 1),
		strings.Replace(resourceFixture, `"identity":[1700000000,1]`, `"identity":[1700000000,1000000]`, 1),
		strings.Replace(resourceFixture, `"rss_pages":100`, `"rss_pages":0`, 1),
		strings.Replace(resourceFixture, `"rss_pages":100`, `"rss_pages":2147483648`, 1),
		strings.Replace(resourceFixture, `"page_bytes":4096`, `"page_bytes":1024`, 1),
		strings.Replace(resourceFixture, `"rss_bytes":409600`, `"rss_bytes":400`, 1),
		strings.Replace(resourceFixture, `"rss_bytes":409600`, `"rss_bytes":18446744073709551616`, 1),
		strings.Replace(resourceFixture, `"user_cpu_us":100000`, `"user_cpu_us":null`, 1),
		strings.Replace(resourceFixture, `"user_cpu_us":100000`, `"user_cpu_us":-1`, 1),
		strings.Replace(resourceFixture, `"user_cpu_us":100000`, `"user_cpu_us":1e5`, 1),
		strings.Replace(resourceFixture, `"cpu_us":102000`, `"cpu_us":100000`, 1),
	} {
		if _, ok := resourceFrame([]byte(bad)); ok {
			t.Fatal("missing/duplicate/overflow/substituted units or CPU accepted")
		}
	}
}
func TestResourcePairsRejectIdentityReplacementPrivilegeAndCPUDecrease(t *testing.T) {
	a, _ := resourceFrame([]byte(resourceFixture))
	b := a
	b.cpu++
	b.user++
	if !resourcePair(a, b, 32767) {
		t.Fatal("valid monotonic same-process samples refused")
	}
	for _, mutate := range []func(*resourceSample){
		func(s *resourceSample) { s.identity[1]++ }, func(s *resourceSample) { s.ids[2] = 0 },
		func(s *resourceSample) { s.ids[5] = 0 }, func(s *resourceSample) { s.pageBytes = 8192 },
		func(s *resourceSample) { s.user = 0 }, func(s *resourceSample) { s.system = 0 }, func(s *resourceSample) { s.cpu = 0 },
	} {
		bad := b
		mutate(&bad)
		if resourcePair(a, bad, 32767) {
			t.Fatal("replacement/privileged/decreasing sample creates a valid interval")
		}
	}
	zero := strings.ReplaceAll(resourceFixture, `"user_cpu_us":100000,"system_cpu_us":2000,"cpu_us":102000`, `"user_cpu_us":0,"system_cpu_us":0,"cpu_us":0`)
	if _, ok := resourceFrame([]byte(zero)); !ok {
		t.Fatal("actual complete zero CPU sample confused with missing")
	}
}
