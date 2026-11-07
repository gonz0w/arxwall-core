// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"bytes"
	"encoding/json"
	"html"
	"net"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Topology deliberately excludes only live references/uses. Ordered slices keep
// equal-looking multipath rows and family boundaries; no map deduplicates them.
type routeTopology struct {
	Family                                    int
	Destination, Zone, Gateway, Flags, Device string
	MTU                                       string
	Locked                                    bool
	Priority                                  int
}
type RouteCountEvidence struct {
	Family int `json:"family"`
	Rows   int `json:"rows"`
}

func routeName(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", c)) {
			return false
		}
	}
	return true
}
func routeUnsigned(s string, bits int) (uint64, bool) {
	n, e := strconv.ParseUint(s, 10, bits)
	return n, e == nil && strconv.FormatUint(n, 10) == s
}

// net.IP/IPMask supplies an independent path from Core's netip decoder.
func routeDestination(s string, family int) (string, string, bool) {
	bits, zero := 32, "0.0.0.0/0"
	if family == 6 {
		bits, zero = 128, "::/0"
	} else if family != 4 {
		return "", "", false
	}
	if s == "default" {
		return zero, "", true
	}
	parts := strings.Split(s, "/")
	if len(parts) > 2 {
		return "", "", false
	}
	address, zone := parts[0], ""
	if at := strings.IndexByte(address, '%'); at >= 0 {
		zone, address = address[at+1:], address[:at]
		if family != 6 || !routeName(zone) {
			return "", "", false
		}
	}
	prefix := bits
	if len(parts) == 2 {
		n, ok := routeUnsigned(parts[1], 8)
		if !ok || n > uint64(bits) {
			return "", "", false
		}
		prefix = int(n)
		if family == 4 {
			octets := strings.Split(address, ".")
			if len(octets) > 4 {
				return "", "", false
			}
			for _, octet := range octets {
				if _, ok := routeUnsigned(octet, 8); !ok {
					return "", "", false
				}
			}
			for len(octets) < 4 {
				octets = append(octets, "0")
			}
			address = strings.Join(octets, ".")
		}
	}
	ip := net.ParseIP(address)
	if ip == nil || family == 4 && (ip.To4() == nil || strings.Contains(address, ":")) || family == 6 && !strings.Contains(address, ":") {
		return "", "", false
	}
	if family == 4 {
		ip = ip.To4()
	} else {
		ip = ip.To16()
	}
	if !ip.Equal(ip.Mask(net.CIDRMask(prefix, bits))) {
		return "", "", false
	}
	canonical := ip.String()
	if family == 6 && ip.To4() != nil {
		canonical = "::ffff:" + ip.To4().String()
	}
	return canonical + "/" + strconv.Itoa(prefix), zone, true
}
func routeGateway(s string) bool {
	if strings.HasPrefix(s, "link#") {
		n, ok := routeUnsigned(strings.TrimPrefix(s, "link#"), 32)
		return ok && n > 0
	}
	if mac, e := net.ParseMAC(s); e == nil {
		return len(mac) == 6
	}
	address := s
	if at := strings.IndexByte(s, '%'); at >= 0 {
		if !strings.Contains(s[:at], ":") || !routeName(s[at+1:]) {
			return false
		}
		address = s[:at]
	}
	return net.ParseIP(address) != nil
}
func routeFlags(s string) bool {
	if len(s) == 0 || len(s) > 24 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("UGHRDMCLSB321chPTlFbnm", c) {
			return false
		}
	}
	return true
}

// Fixed base route(8) output, not Core's netstat output or production parser.
// Empty output, incomplete headings or a bad later row never return prefix facts.
func routeOracle(data []byte, family int) ([]routeTopology, bool) {
	if len(data) == 0 || len(data) > 2<<20 || data[len(data)-1] != '\n' || !utf8.Valid(data) || family != 4 && family != 6 {
		return nil, false
	}
	for _, c := range data {
		if c < 32 && c != '\n' && c != '\t' || c == 127 {
			return nil, false
		}
	}
	rows := []routeTopology{}
	want := "Internet:"
	if family == 6 {
		want = "Internet6:"
	}
	phase := 0
	scan := bufio.NewScanner(bytes.NewReader(data))
	scan.Buffer(make([]byte, 1024), 8192)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if phase < 3 {
			if phase == 0 && line == "Routing tables" || phase == 1 && line == want || phase == 2 && strings.Join(fields, " ") == "Destination Gateway Flags Refs Use Mtu Prio Iface" {
				phase++
				continue
			}
			return nil, false
		}
		if len(fields) != 8 || len(rows) >= 4096 {
			return nil, false
		}
		dst, zone, ok := routeDestination(fields[0], family)
		_, refs := routeUnsigned(fields[3], 64)
		_, uses := routeUnsigned(fields[4], 64)
		prio, priority := routeUnsigned(fields[6], 8)
		if !ok || !routeGateway(fields[1]) || !routeFlags(fields[2]) || !refs || !uses || !priority || !routeName(fields[7]) {
			return nil, false
		}
		mtu, locked := fields[5], false
		if mtu != "-" {
			locked = strings.HasSuffix(mtu, "L")
			mtu = strings.TrimSuffix(mtu, "L")
			n, valid := routeUnsigned(mtu, 32)
			if !valid || n == 0 {
				return nil, false
			}
		}
		rows = append(rows, routeTopology{family, dst, zone, fields[1], fields[2], fields[7], mtu, locked, int(prio)})
	}
	// The base utility prints only the title for a genuinely empty family.
	if scan.Err() != nil || phase != 1 && phase != 3 {
		return nil, false
	}
	return rows, true
}

func publicRoute(row object) (routeTopology, bool) {
	if len(row) != 11 {
		return routeTopology{}, false
	}
	family, f := integer(row["family"], 6)
	dst, zone, d := routeDestination(text(row["destination"]), family)
	priority, p := integer(row["priority"], 255)
	if !f || !d || zone != "" || dst != row["destination"] || !p || !routeGateway(text(row["gateway"])) || !routeFlags(text(row["flags"])) || !routeName(text(row["interface"])) || !decimal(row["references"]) || !decimal(row["uses"]) {
		return routeTopology{}, false
	}
	z, exists := row["destination_zone"].(string)
	if !exists || z != "" && (family != 6 || !routeName(z)) {
		return routeTopology{}, false
	}
	mtu, locked := "-", false
	value, mtuPresent := row["mtu"]
	lock, lockPresent := row["mtu_locked"]
	if !mtuPresent || !lockPresent {
		return routeTopology{}, false
	}
	if value != nil {
		n, ok := integer(value, 1<<32-1)
		if !ok || n == 0 {
			return routeTopology{}, false
		}
		mtu = strconv.Itoa(n)
	}
	if lock != nil {
		if lock != true || value == nil {
			return routeTopology{}, false
		}
		locked = true
	}
	return routeTopology{family, dst, z, text(row["gateway"]), text(row["flags"]), text(row["interface"]), mtu, locked, priority}, true
}

func routeMatch(before, after []routeTopology, rows []object) bool {
	if !reflect.DeepEqual(before, after) || len(before) != len(rows) {
		return false
	}
	for i, row := range rows {
		actual, ok := publicRoute(row)
		if !ok || actual != before[i] {
			return false
		}
	}
	return true
}

var routeTableRE = regexp.MustCompile(`(?s)<div class="table-scroll" role="region" aria-label="Route inventory" tabindex="0"><table>(.*?)</table></div>`)

func routeHTML(data []byte, value object) bool {
	rows, _, e := page(value, "routes", generation(value))
	if e != nil || !safeHTMLScripts(data) || htmlGeneration(data) != generation(value) {
		return false
	}
	tables := routeTableRE.FindAllSubmatch(data, -1)
	if len(tables) != 1 {
		return false
	}
	bodies := tableBodyRE.FindAllSubmatch(tables[0][1], -1)
	if len(bodies) != 1 {
		return false
	}
	htmlRows := tableRowRE.FindAllSubmatch(bodies[0][1], -1)
	if len(rows) == 0 {
		message := "Route facts unavailable."
		if obj(value["page"])["total"] != nil {
			message = "No routes returned."
		}
		return len(htmlRows) == 1 && string(htmlRows[0][1]) == `<td colspan="8">`+message+`</td>`
	}
	if len(htmlRows) != len(rows) {
		return false
	}
	for i, row := range rows {
		if _, ok := publicRoute(row); !ok {
			return false
		}
		destination, mtu := text(row["destination"]), "Unknown"
		if zone := text(row["destination_zone"]); zone != "" {
			destination += " (" + zone + ")"
		}
		if n, ok := row["mtu"].(json.Number); ok {
			mtu = string(n)
		}
		want := []string{"IPv" + string(row["family"].(json.Number)), destination, text(row["gateway"]), text(row["interface"]), text(row["flags"]), mtu, text(row["references"]), text(row["uses"])}
		cells := tableCellRE.FindAllStringSubmatch(string(htmlRows[i][1]), -1)
		if len(cells) != len(want) {
			return false
		}
		for j, cell := range cells {
			if cell[1] != html.EscapeString(want[j]) {
				return false
			}
		}
	}
	return true
}

func (s *suite) routeSnapshot() ([]routeTopology, error) {
	rows := []routeTopology{}
	for i, family := range []int{4, 6} {
		data, ok := command(s.ctx, "/sbin/route", "-n", "-T", "0", "show", []string{"-inet", "-inet6"}[i])
		facts, valid := routeOracle(data, family)
		if !ok || !valid {
			return nil, errContract
		}
		rows = append(rows, facts...)
	}
	return rows, nil
}

func sameRoutePage(a, b object) bool {
	if _, _, e := page(a, "routes", generation(a)); e != nil {
		return false
	}
	if _, _, e := page(b, "routes", generation(a)); e != nil {
		return false
	}
	for _, key := range []string{"ipv4", "ipv6", "complete", "page"} {
		if !reflect.DeepEqual(a[key], b[key]) {
			return false
		}
	}
	for _, key := range []string{"started", "completed", "routing_table", "stopped"} {
		if !reflect.DeepEqual(obj(a["observation"])[key], obj(b["observation"])[key]) {
			return false
		}
	}
	return true // Only view as_of and currently collecting may differ on replay.
}

func (s *suite) nativeRoutes(a, b *client, directory string) error {
	previous, e := api(a, s.ctx, "/api/v1/observations/current", 200)
	if e != nil || !summary(previous) {
		return errContract
	}
	before, e := s.routeSnapshot()
	if e != nil {
		return e
	}
	v, e := s.nextObservation(a, generation(previous))
	if e != nil {
		return e
	}
	counts := []RouteCountEvidence{}
	for _, item := range []struct {
		key    string
		family int
	}{{"ipv4_routes", 4}, {"ipv6_routes", 6}} {
		section := obj(v[item.key])
		n, ok := integer(section["count"], 4096)
		if !ok || n == 0 || section["state"] != "ready" || section["latest_status"] != "ready" {
			return errContract // Both families must exist in this known fixture.
		}
		counts = append(counts, RouteCountEvidence{item.family, n})
	}
	id := generation(v)
	query := url.Values{"generation": {id}, "limit": {"1"}}
	allRows := []object{}
	seen := map[string]bool{}
	for offset := 0; offset < 8193; offset++ {
		path := "/api/v1/observations/current/routes?" + query.Encode()
		value, err := api(a, s.ctx, path, 200)
		if err != nil || value["complete"] != true || !reflect.DeepEqual(value["ipv4"], v["ipv4_routes"]) || !reflect.DeepEqual(value["ipv6"], v["ipv6_routes"]) {
			return errContract
		}
		rows, next, err := page(value, "routes", id)
		if err != nil || len(rows) != 1 || obj(value["page"])["offset"] != json.Number(strconv.Itoa(offset)) || obj(value["page"])["limit"] != json.Number("1") {
			return errContract
		}
		args := []string{"--generation", id, "--limit", "1", "routes"}
		if query.Get("cursor") != "" {
			args = []string{"--cursor", query.Get("cursor"), "routes"}
		}
		cli, err := s.cli(directory, strings.TrimPrefix(a.base, "http://"), true, args...)
		if err != nil || !sameRoutePage(value, cli) {
			return errContract
		}
		browserPath := "/networks/routes?" + query.Encode()
		full, err := b.get(s.ctx, browserPath)
		part, err2 := b.fragment(s.ctx, browserPath)
		if err != nil || err2 != nil || full.status != 200 || part.status != 200 || !workspaceFragment(part) || !routeHTML(full.body, value) || !routeHTML(part.body, value) {
			return errContract
		}
		// A second read of every selected page preserves exact facts and times.
		replay, err := api(a, s.ctx, path, 200)
		if err != nil || !sameRoutePage(value, replay) {
			return errContract
		}
		allRows = append(allRows, rows...)
		if next == "" {
			after, err := s.routeSnapshot()
			if err != nil || len(allRows) != counts[0].Rows+counts[1].Rows || !routeMatch(before, after, allRows) {
				return errContract
			}
			for i, row := range allRows {
				family := json.Number("4")
				if i >= counts[0].Rows {
					family = json.Number("6")
				}
				if row["family"] != family {
					return errContract
				}
			}
			s.report.RouteCounts = counts
			return nil
		}
		if seen[next] {
			return errContract
		}
		seen[next] = true
		query = url.Values{"cursor": {next}}
	}
	return errContract
}
