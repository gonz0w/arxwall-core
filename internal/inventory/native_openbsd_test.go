// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && cgo

package inventory

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type nativeCounter struct {
	Name  string `json:"name"`
	Index uint32 `json:"index"`
	MTU   uint32 `json:"mtu"`
	In    uint64 `json:"in"`
	Out   uint64 `json:"out"`
}

func oracleCounters(t *testing.T) map[string]nativeCounter {
	t.Helper()
	cmd := exec.Command("/home/arxwall-inventory/counters")
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	b, e := cmd.Output()
	if e != nil {
		t.Fatal("independent counter oracle", e)
	}
	var counters []nativeCounter
	if e := json.Unmarshal(b, &counters); e != nil {
		t.Fatal(e)
	}
	result := make(map[string]nativeCounter)
	for _, c := range counters {
		if _, ok := result[c.Name]; ok {
			t.Fatal("duplicate independent counter")
		}
		result[c.Name] = c
	}
	return result
}
func independentRouteRows(t *testing.T, family int) []string {
	t.Helper()
	af := "-inet"
	if family == 6 {
		af = "-inet6"
	}
	cmd := exec.Command("/sbin/route", "-n", "-T", "0", "show", af)
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	b, e := cmd.Output()
	if e != nil {
		t.Fatal("independent route oracle", e)
	}
	var result []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "Routing" || f[0] == "Internet:" || f[0] == "Internet6:" || f[0] == "Destination" {
			continue
		}
		if len(f) != 8 {
			t.Fatal("unrecognized independent route format")
		}
		// Independent oracle uses Go net/IPMask rather than the production
		// netip parser. Discard only live Refs/Use accounting for topology.
		dst := f[0]
		if dst == "default" {
			dst = "0.0.0.0/0"
			if family == 6 {
				dst = "::/0"
			}
		}
		parts := strings.Split(dst, "/")
		ipText := parts[0]
		zone := ""
		if i := strings.IndexByte(ipText, '%'); i >= 0 {
			zone = ipText[i+1:]
			ipText = ipText[:i]
		}
		bits := 128
		if family == 4 {
			bits = 32
			octets := strings.Split(ipText, ".")
			for len(octets) < 4 {
				octets = append(octets, "0")
			}
			ipText = strings.Join(octets, ".")
		}
		prefix := bits
		if len(parts) == 2 {
			prefix, e = strconv.Atoi(parts[1])
			if e != nil {
				t.Fatal(e)
			}
		}
		ip := net.ParseIP(ipText)
		if ip == nil {
			t.Fatal("invalid oracle address")
		}
		if family == 4 {
			ip = ip.To4()
		}
		// net.IP.String unmapped IPv4-in-IPv6 forms are rendered explicitly
		// to match a canonical IPv6 destination, including ::ffff:0.0.0.0.
		canonical := ip.String()
		if family == 6 && ip.To4() != nil {
			canonical = "::ffff:" + ip.To4().String()
		}
		dst = canonical + "/" + strconv.Itoa(prefix)
		result = append(result, strings.Join([]string{dst, zone, f[1], f[2], f[5], f[6], f[7]}, "|"))
	}
	sort.Strings(result)
	return result
}
func collectedRouteRows(routes []Route) []string {
	result := make([]string, 0, len(routes))
	for _, r := range routes {
		mtu := "-"
		if r.MTU != nil {
			mtu = strconv.FormatUint(uint64(*r.MTU), 10)
			if r.MTULocked != nil && *r.MTULocked {
				mtu += "L"
			}
		}
		result = append(result, strings.Join([]string{r.Destination, r.DestinationZone, r.Gateway, r.Flags, mtu, strconv.Itoa(int(r.Priority)), r.Interface}, "|"))
	}
	sort.Strings(result)
	return result
}
func TestNativeUnprivilegedInventory(t *testing.T) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Fatal("run only as the disposable unprivileged fixture identity")
	}
	oracle := execute(context.Background(), osRead, 3*time.Second, maxOutput)
	identity, err := parseOS(oracle.stdout)
	if oracle.status != Ready || err != nil {
		t.Fatal("independent identity utility failed")
	}
	before := oracleCounters(t)
	before4 := independentRouteRows(t, 4)
	before6 := independentRouteRows(t, 6)
	s := Collect(context.Background())
	after := oracleCounters(t)
	for _, status := range []Status{s.OS.Status, s.Interfaces.Status, s.Counters.Status, s.IPv4Routes.Status, s.IPv6Routes.Status, s.Services.Status} {
		if status != Ready {
			t.Fatalf("native section failed: %+v", s)
		}
	}
	if s.OS.Facts == nil || *s.OS.Facts != identity || s.OS.Facts.Name != "OpenBSD" || (s.OS.Facts.Release != "7.9" && s.OS.Facts.Release != "8.0") || s.OS.Facts.Architecture != "amd64" {
		t.Fatal("OS mismatch")
	}
	ifs, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	independent := make(map[string]net.Interface)
	for _, item := range ifs {
		independent[item.Name] = item
	}
	if len(*s.Interfaces.Facts) != len(independent) {
		t.Fatal("interface count mismatch")
	}
	for _, item := range *s.Interfaces.Facts {
		other, ok := independent[item.Name]
		if !ok || int(item.Index) != other.Index || item.MTU != nil && int(*item.MTU) != other.MTU {
			t.Fatal("independent interface mismatch", item.Name)
		}
		addresses, e := other.Addrs()
		if e != nil {
			t.Fatal(e)
		}
		var want, got []string
		for _, a := range addresses {
			want = append(want, a.String())
		}
		for _, a := range item.Addresses {
			ip := strings.Split(a.IP, "%")[0]
			wantIP := net.ParseIP(ip)
			if wantIP == nil {
				t.Fatal("invalid collected address")
			}
			got = append(got, wantIP.String()+"/"+strconv.Itoa(int(a.PrefixLength)))
		}
		sort.Strings(want)
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("independent addresses mismatch", item.Name, got, want)
		}
	}
	if len(*s.Counters.Facts) != len(before) || len(before) != len(after) {
		t.Fatal("counter inventory changed")
	}
	for _, c := range *s.Counters.Facts {
		lo, ok1 := before[c.Name]
		hi, ok2 := after[c.Name]
		if !ok1 || !ok2 || c.MTU != lo.MTU || c.MTU != hi.MTU || c.ReceivedBytes < lo.In || c.ReceivedBytes > hi.In || c.SentBytes < lo.Out || c.SentBytes > hi.Out {
			t.Fatal("independent live counter bracket mismatch", c.Name)
		}
	}
	after4 := independentRouteRows(t, 4)
	after6 := independentRouteRows(t, 6)
	if !reflect.DeepEqual(before4, after4) || !reflect.DeepEqual(before6, after6) {
		t.Fatal("independent route topology changed during sample")
	}
	if !reflect.DeepEqual(collectedRouteRows(*s.IPv4Routes.Facts), before4) || !reflect.DeepEqual(collectedRouteRows(*s.IPv6Routes.Facts), before6) {
		t.Fatal("independent route facts mismatch")
	}
	t.Logf("unprivileged UID %d: %d interfaces, %d counters, %d IPv4 routes, %d IPv6 routes match independent oracles", os.Geteuid(), len(ifs), len(*s.Counters.Facts), len(before4), len(before6))
}
func TestNativeRootCollectionIsRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only negative entry point; separately required by native launcher")
	}
	s := Collect(context.Background())
	if s.OS.Status != PermissionDenied || s.Interfaces.Facts != nil || s.Counters.Facts != nil || s.IPv4Routes.Facts != nil || s.IPv6Routes.Facts != nil || s.Services.Facts != nil || s.Services.Status != PermissionDenied {
		t.Fatal("root unexpectedly allowed")
	}
}
