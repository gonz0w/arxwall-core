// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type gatewayReader interface {
	Gateway(context.Context, backend.Draft) (backend.GatewayReview, error)
}
type choice struct{ Key, Label string }
type draftField struct {
	Key, Label, Hint string
	Choices          []choice
}
type draftGroup struct {
	Title, Description string
	Fields             []draftField
}
type draftChange struct{ Label, Before, After string }

func (f draftField) display(value string) string {
	if value == "" {
		return "Blank"
	}
	for _, option := range f.Choices {
		if option.Key == value {
			return option.Label
		}
	}
	return value
}

type portMatch struct {
	Key, Role, Name string
	Listed          bool
}

type observedPrefix struct {
	name    string
	network netip.Prefix
	domain  uint32
}

type subnetOverlap struct {
	Key, Role, Network, Interface, Observed string
	Domain                                  uint32
}

type gatewayPage struct {
	RouteIssue           string
	RoutesChecked        bool
	Overlaps             []subnetOverlap
	IncompleteAddresses  bool
	InventoryIssue       string
	Ports                []portMatch
	Generation, Observed string
	Original             string
	Changes              []draftChange
	Groups               []draftGroup
	Review               backend.GatewayReview
	Failure              string
	ImportError          bool
}

func field(k, l, h string, choices ...choice) draftField { return draftField{k, l, h, choices} }
func zoneFields(prefix, label string) []draftField {
	return []draftField{
		field(prefix+"_addr", label+" gateway", "IPv4 address with prefix, such as 192.168.50.1/24"),
		field(prefix+"_pool", label+" DHCP range", "Leave blank for automatic or use first IP - last IP."),
		field(prefix+"_fixed", label+" exclusions and reservations", "Separate entries with commas. Use an IP to exclude it or IP=MAC to reserve it."),
	}
}
func gatewayGroups() []draftGroup {
	return []draftGroup{
		{"Internet connection", "Use the interface names on your appliance. The initial names are examples.", []draftField{
			field("wan", "WAN interface", "For example, em0"),
			field("wan_mode", "IPv4 configuration", "", choice{"dhcp", "DHCP client"}, choice{"static", "Static address"}),
			field("wan_addr", "WAN address", "Include the prefix length. Optional for a DHCP lease."),
			field("next_hop", "Upstream gateway", "Required only for a static WAN."),
		}},
		{"Trusted network", "The basic draft limits administration to LAN. Existing policies keep their management path.", append([]draftField{field("lan", "LAN interface", "Use a different port from WAN.")}, zoneFields("lan", "LAN")...)},
		{"DMZ", "Give public-facing servers a separate network. A tagged DMZ uses the LAN port. With no DMZ, all DMZ settings are ignored.", append([]draftField{
			field("dmz_mode", "Connection", "", choice{"physical", "Separate interface"}, choice{"tagged", "VLAN on LAN"}, choice{"off", "No DMZ"}),
			field("dmz", "DMZ interface", "Used only for a separate interface."),
			field("tag", "VLAN tag", "Tagged DMZ only. The switch must support this tag."),
		}, zoneFields("dmz", "DMZ")...)},
		{"Client services", "DHCP supplies each zone’s own gateway for routing, DNS and time.", []draftField{
			field("lease", "Lease duration in hours", "1 to 168 hours"),
			field("dns", "DNS mode", "", choice{"local", "Local DNSSEC validation"}, choice{"forward", "Forward to external DNS"}),
			field("forwarders", "DNS forwarders", "One or two IPv4 addresses separated by a comma. No automatic fallback."),
		}},
		{"Routing and IPv6", "Include existing networks that must stay separate.", []draftField{
			field("routes", "Other routed networks", "Comma-separated prefixes. Omit the default route."),
			field("vpn", "VPN networks", "Comma-separated prefixes."),
			field("delegation", "IPv6 delegation", "Optional. Supply enough space for a /64 in each internal zone."),
		}},
		{"Firewall defaults", "New connections from DMZ to LAN and unsolicited WAN access stay blocked.", []draftField{
			field("lan_dmz", "LAN to DMZ", "", choice{"allow", "Allow initiated traffic"}, choice{"deny", "Deny new connections"}),
			field("dmz_web", "DMZ to Internet", "", choice{"web", "Public web only (TCP 80 and 443)"}, choice{"deny", "Deny new connections"}),
		}},
	}
}

func (h *handler) gateway(w http.ResponseWriter, r *http.Request, s session) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		deny(w, 400)
		return
	}
	g := &gatewayPage{Groups: gatewayGroups()}
	keys := []string{"version"}
	for _, group := range g.Groups {
		for _, f := range group.Fields {
			keys = append(keys, f.Key)
		}
	}
	var draft, original backend.Draft
	var action string
	if r.Method == http.MethodPost {
		v, ok := readForm(w, r)
		if !ok || subtle.ConstantTimeCompare([]byte(v.Get("csrf")), []byte(s.csrf)) != 1 {
			deny(w, 403)
			return
		}
		switch {
		case exactFields(v, "csrf", "draft"):
			draft = savedDraft(v.Get("draft"), keys)
			if draft == nil {
				g.ImportError = true
				g.Failure = "Paste a complete gateway v1 draft up to 8 KiB. Use the downloaded JSON or draft gateway-export. Full policies and review reports cannot be opened here."
				h.render(w, 400, "page", viewData{Title: "Gateway setup", Path: r.URL.Path, Nav: navigation(r.URL.Path), CSRF: s.csrf, Gateway: g})
				return
			}
			original = draft
			var compact bytes.Buffer
			// savedDraft already checked the complete JSON document.
			if err := json.Compact(&compact, []byte(v.Get("draft"))); err != nil {
				deny(w, 400)
				return
			}
			g.Original = compact.String()
		case exactFields(v, append(keys, "csrf", "action")...), exactFields(v, append(keys, "csrf", "action", "original")...):
			if v.Has("original") {
				g.Original = v.Get("original")
				original = savedDraft(g.Original, keys)
				if original == nil {
					deny(w, 400)
					return
				}
			}
			action = v.Get("action")
			switch action {
			case "review", "download", "inventory", "routes":
			default:
				deny(w, 400)
				return
			}
			draft = backend.Draft{}
			for _, k := range keys {
				draft[k] = v.Get(k)
			}
			if draft["version"] != "1" {
				deny(w, 400)
				return
			}
		default:
			deny(w, 403)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	api, available := h.backend.(gatewayReader)
	var result backend.GatewayReview
	var err error
	if available {
		result, err = api.Gateway(ctx, draft)
	}
	valid := available && err == nil && len(result.Draft) == len(keys)
	for _, k := range keys {
		_, found := result.Draft[k]
		valid = valid && found
	}
	status := 200
	if !valid {
		status = 502
		g.Failure = "Core could not review this draft. Check the connection and input lengths, then retry."
		g.Review.Draft = draft
	} else if action == "download" && len(result.Errors) == 0 {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="gateway-draft.json"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result.Draft)
		return
	} else {
		g.Review = result
		if len(result.Errors) == 0 {
			switch action {
			case "inventory":
				g.checkPorts(ctx, h.backend)
			case "routes":
				g.checkRoutes(ctx, h.backend)
			}
			if original != nil {
				g.compare(original)
			}
		}
	}
	h.render(w, status, "page", viewData{Title: "Gateway setup", Path: r.URL.Path, Nav: navigation(r.URL.Path), CSRF: s.csrf, Gateway: g})
}

func currentGatewayFacts(m *backend.Metadata, s *backend.Section) bool {
	return m != nil && !m.Stopped && backend.Generation(m.Generation) &&
		s != nil && s.State == "ready" && s.Latest == "ready" &&
		s.FactsCompleted != nil && !s.FactsCompleted.IsZero() &&
		!m.AsOf.Before(*s.FactsCompleted) && m.AsOf.Sub(*s.FactsCompleted) <= 30*time.Second
}

// A separate action keeps each review bounded to one observation page.
// IPv6 may be unavailable. Only the IPv4 section supplies route evidence.
func (g *gatewayPage) checkRoutes(ctx context.Context, api reader) {
	g.RouteIssue = "Cannot compare IPv4 routes. Check that the latest observation covers table 0 and fits on one page of 500 routes."
	doc, err := api.Read(ctx, "routes", url.Values{"limit": {"500"}})
	m, s, p := doc.Observation, doc.IPv4, doc.Page
	if err != nil || !currentGatewayFacts(m, s) || m.RoutingTable != 0 || s.Count == nil ||
		p == nil || p.Offset != 0 || p.Next != nil || p.Total == nil {
		return
	}
	doc.DecodeRows("routes")
	if *p.Total != len(doc.RouteRows) {
		return
	}
	var routes []observedPrefix
	count := 0
	for _, r := range doc.RouteRows {
		if r.Family == 6 {
			continue
		}
		prefix, err := netip.ParsePrefix(r.Destination)
		if r.Family != 4 || err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || r.DestinationZone != "" || r.Interface == "" {
			return
		}
		count++
		if prefix.Bits() == 0 {
			continue
		}
		routes = append(routes, observedPrefix{name: r.Interface, network: prefix})
	}
	if count != *s.Count {
		return
	}
	g.compareSubnets(routes)
	if g.IncompleteAddresses {
		g.Overlaps = nil
		return
	}
	g.RouteIssue = ""
	g.RoutesChecked = true
	g.Generation = m.Generation
	g.Observed = utcStamp(*s.FactsCompleted)
}

// A partial page cannot establish that a proposed name was absent.
// Keep observation failure independent of the reviewed draft.
func (g *gatewayPage) checkPorts(ctx context.Context, api reader) {
	doc, err := api.Read(ctx, "interfaces", url.Values{"limit": {"500"}})
	if err != nil {
		g.InventoryIssue = "Cannot compare interface names. Core could not provide an inventory."
		return
	}
	m, s, p := doc.Observation, doc.Section, doc.Page
	if !currentGatewayFacts(m, s) {
		g.InventoryIssue = "Cannot compare interface names. No current inventory is available."
		return
	}
	doc.DecodeRows("interfaces")
	g.InventoryIssue = "Cannot compare interface names. The inventory is incomplete."
	if p == nil || p.Offset != 0 || p.Next != nil ||
		p.Total == nil || s.Count == nil || *p.Total != *s.Count || *p.Total != len(doc.InterfaceRows) {
		return
	}
	names := make(map[string]bool, len(doc.InterfaceRows))
	for _, row := range doc.InterfaceRows {
		if row.Name == "" || names[row.Name] {
			return
		}
		names[row.Name] = true
	}
	g.InventoryIssue = ""
	g.Generation = m.Generation
	g.Observed = utcStamp(*s.FactsCompleted)
	d := g.Review.Draft
	for _, key := range []string{"wan", "lan", "dmz"} {
		if key == "dmz" && d["dmz_mode"] != "physical" {
			continue
		}
		g.Ports = append(g.Ports, portMatch{key, strings.ToUpper(key), d[key], names[d[key]]})
	}
	var addresses []observedPrefix
	for _, row := range doc.InterfaceRows {
		for _, a := range row.Addresses {
			ip, err := netip.ParseAddr(a.IP)
			if err != nil || ip.Is4In6() || a.PrefixLength == 0 || int(a.PrefixLength) > ip.BitLen() {
				g.IncompleteAddresses = true
				continue
			}
			if ip.Is4() {
				addresses = append(addresses, observedPrefix{name: row.Name, network: netip.PrefixFrom(ip, int(a.PrefixLength)).Masked(), domain: row.RoutingDomain})
			}
		}
	}
	g.compareSubnets(addresses)
}

// Report one example per role. An overlap across routing domains is
// a reason to inspect the assignments, not proof of a routing conflict.
func (g *gatewayPage) compareSubnets(rows []observedPrefix) {
	d := g.Review.Draft
	for _, role := range []string{"wan", "lan", "dmz"} {
		key := role + "_addr"
		if (role == "dmz" && d["dmz_mode"] == "off") || (role == "wan" && d[key] == "") {
			continue
		}
		network, err := netip.ParsePrefix(d[key])
		if err != nil || !network.Addr().Is4() {
			g.IncompleteAddresses = true
			continue
		}
		assigned := d[role]
		if role == "dmz" && d["dmz_mode"] == "tagged" {
			assigned = "vlan" + d["tag"]
		}
		for _, row := range rows {
			if row.name != assigned && network.Overlaps(row.network) {
				g.Overlaps = append(g.Overlaps, subnetOverlap{
					Key: key, Role: strings.ToUpper(role), Network: network.Masked().String(),
					Interface: row.name, Observed: row.network.String(), Domain: row.domain,
				})
				break
			}
		}
	}
}

// Only the current draft goes to Core. The browser-supplied comparison
// is descriptive and never establishes the active configuration.
func (g *gatewayPage) compare(original backend.Draft) {
	for _, group := range g.Groups {
		for _, field := range group.Fields {
			before, after := original[field.Key], g.Review.Draft[field.Key]
			if before != after {
				g.Changes = append(g.Changes, draftChange{field.Label, field.display(before), field.display(after)})
			}
		}
	}
}

// Reject ambiguous input before re-encoding for Core. Core owns validation
// of addresses, service settings and their relationships.
func savedDraft(raw string, keys []string) backend.Draft {
	if len(raw) > 8192 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	d := backend.Draft{}
	for dec.More() {
		key, err := dec.Token()
		k, ok := key.(string)
		if err != nil || !ok {
			return nil
		}
		if _, found := d[k]; found {
			return nil
		}
		token, err := dec.Token()
		value, ok := token.(string)
		if err != nil || !ok || len(value) > 512 || strings.IndexFunc(value, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
			return nil
		}
		d[k] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(d) != len(keys) || d["version"] != "1" {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil
	}
	for _, key := range keys {
		if _, ok := d[key]; !ok {
			return nil
		}
	}
	return d
}
