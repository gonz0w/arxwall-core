// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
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
type draftChange struct{ Key, Label, Before, After string }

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

type addressReview struct {
	Key, Role, Interface, Proposed, Observed string
	Domain                                   uint32
}

type taggedDMZReview struct {
	Name, Parent string
	Domain       uint32
	Exists       bool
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

type routeVPNOverlap struct{ Route, VPN string }

type subnetOverlap struct {
	Key, Role, Network, Interface, Observed string
	Domain                                  uint32
}

type defaultRoute struct {
	Interface, Gateway  string
	OtherPort, OtherHop bool
}

type forwarderRoutes struct {
	Address     string
	DefaultOnly bool
	Matches     []backend.Route
}

type routeReview struct {
	Forwarders []forwarderRoutes
	Defaults   []defaultRoute
	StaticWAN  bool
	Family     uint8
	Observed   string
	Overlaps   []subnetOverlap
}

type networkEdit struct{ Change, Prefix string }

// Edit only the supplied conflict-check list. Core reviews the combined
// networks against the rest of the gateway draft.
func (e networkEdit) apply(d backend.Draft) string {
	op, key, _ := strings.Cut(e.Change, "_")
	if (op != "add" && op != "remove") || (key != "routes" && key != "vpn") {
		return "Choose a routed or VPN network action."
	}
	prefix, err := netip.ParsePrefix(e.Prefix)
	if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
		return "Enter one IPv4 or IPv6 network prefix without host bits. Omit the default route."
	}
	var entries []string
	if d[key] != "" {
		entries = strings.Split(d[key], ",")
	}
	match := -1
	for i, item := range entries {
		existing, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil || existing != prefix {
			continue
		}
		if op == "add" {
			return "That network is already in the selected list."
		}
		if match >= 0 {
			return "That network appears more than once. Correct the selected list first."
		}
		match = i
	}
	if op == "add" {
		entries = append(entries, " "+prefix.String())
	} else {
		if match < 0 {
			return "That network is missing from the selected list."
		}
		entries = append(entries[:match], entries[match+1:]...)
	}
	list := strings.TrimSpace(strings.Join(entries, ","))
	if len(list) > 512 {
		return "This change would exceed the 512-character limit. Shorten the selected list."
	}
	d[key] = list
	return ""
}

type dhcpEdit struct{ Change, IP, MAC string }

type localAddress struct {
	Address, Interface string
	Domain             uint32
}

type dhcpReservation struct{ Address, MAC string }
type poolSpan struct{ first, last netip.Addr }

type dhcpAssignments struct {
	spans        []poolSpan
	Capacity     uint64
	Reservations []dhcpReservation
	Exclusions   []string
}
type reservationLocation struct{ Zone, Address string }
type reservationMove struct {
	MAC, Key string
	From, To reservationLocation
}

type reservationChange struct {
	Zone, Key, Address, Before, After string
}

type reuseWarning struct {
	Zone, Key, Address string
}

type dhcpConflict struct {
	Zone, Key, Address, Interface string
	Domain                        uint32
}

type lanReconnect struct {
	Port, Gateway, Network string
}

type dnsChanges struct {
	Added, Removed []string
	Unknown        bool
}

type delegationChange struct {
	Unknown, HadPrefix bool
}

func gatewayServiceField(key string) bool {
	switch key {
	case "lease", "lan_pool", "lan_fixed", "dmz_pool", "dmz_fixed", "dns", "forwarders":
		return true
	}
	return false
}

type replacementScope struct {
	Services        bool
	Static, Outside []draftField
}

// Describe changed fields only. The browser has neither the base policy
// nor its profile. Candidate.replaceGateway remains authoritative.
func (scope *replacementScope) classify(field draftField, before, after string) {
	if gatewayServiceField(field.Key) {
		scope.Services = true
		return
	}
	if gatewayStaticField(field.Key, before, after) {
		scope.Static = append(scope.Static, field)
	} else {
		scope.Outside = append(scope.Outside, field)
	}
}

func gatewayStaticField(key, before, after string) bool {
	switch key {
	case "next_hop":
		return true
	case "wan_addr", "lan_addr", "dmz_addr":
		old, oldErr := netip.ParsePrefix(before)
		next, nextErr := netip.ParsePrefix(after)
		return oldErr == nil && nextErr == nil && old.Addr().Is4() && old.Masked() == next.Masked()
	}
	return false
}

type dmzAccessChange struct {
	LAN, Web bool
}

type gatewayPage struct {
	ReservationMoves     []reservationMove
	DMZAccess            dmzAccessChange
	RouteVPNOverlaps     []routeVPNOverlap
	NetworkEdit          networkEdit
	NetworkError         string
	WANOverlaps          []subnetOverlap
	StaticPreview        bool
	OpenedStaticWAN      bool
	ServicePreview       bool
	Replacement          replacementScope
	DelegationChange     *delegationChange
	DNSChanges           dnsChanges
	ReservationChanges   []reservationChange
	DHCPConversions      []reservationChange
	DMZConnectionChanged bool
	Reuse                []reuseWarning
	UnknownReuse         []string
	Reconnect            *lanReconnect
	Addresses            []addressReview
	TaggedDMZ            *taggedDMZReview
	Assignments          map[string]dhcpAssignments
	ReservationConflicts []dhcpConflict
	PoolConflicts        []dhcpConflict
	UnknownPools         []string
	LocalNextHop         *localAddress
	LocalForwarders      []localAddress
	Entry                dhcpEdit
	EntryError           string
	Routes               []routeReview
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

// The supplied host can suggest upstream translation, but neither a
// network boundary nor an observed alias identifies the WAN lease.
func (g *gatewayPage) WANScope() string {
	prefix, err := netip.ParsePrefix(g.Review.Draft["wan_addr"])
	if err != nil || !prefix.Addr().Is4() {
		return ""
	}
	switch {
	case prefix.Addr().IsPrivate():
		return "private"
	case netip.MustParsePrefix("100.64.0.0/10").Contains(prefix.Addr()):
		return "shared"
	}
	return ""
}

// The managed gateway binds DNS and time to the first host of each
// reviewed internal /64. This describes the draft, not service health.
func (g *gatewayPage) ipv6Gateway(raw string) netip.Prefix {
	delegation, err := netip.ParsePrefix(g.Review.Draft["delegation"])
	if err != nil || !delegation.Addr().Is6() || delegation.Bits() > 64 {
		return netip.Prefix{}
	}
	network, err := netip.ParsePrefix(raw)
	if err != nil || network.Bits() != 64 || network != network.Masked() || !delegation.Contains(network.Addr()) {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(network.Addr().Next(), network.Bits())
}

func (g *gatewayPage) IPv6Listener(raw string) string {
	if gateway := g.ipv6Gateway(raw); gateway.IsValid() {
		return gateway.Addr().String()
	}
	return ""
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

// The editor changes one v1 list. Core still owns all subnet, lease,
// reservation and cross-zone validation.
func (e dhcpEdit) apply(d backend.Draft) string {
	if e == (dhcpEdit{}) {
		return ""
	}
	op, zone, _ := strings.Cut(e.Change, "_")
	if (op != "add" && op != "update" && op != "remove") || (zone != "lan" && zone != "dmz") {
		return "Choose how to change the LAN or DMZ list."
	}
	if zone == "dmz" && d["dmz_mode"] == "off" {
		return "Enable the DMZ before editing its DHCP entries."
	}
	ip, err := netip.ParseAddr(e.IP)
	if err != nil || !ip.Is4() {
		return "Enter one IPv4 address."
	}
	key := zone + "_fixed"
	list := d[key]
	value := e.IP
	if e.MAC != "" {
		if op == "remove" {
			return "Clear the MAC address to remove an entry by IP."
		}
		mac, err := net.ParseMAC(e.MAC)
		if err != nil || len(mac) != 6 {
			return "Use a MAC address such as 02:00:00:00:00:10 or leave it blank."
		}
		value += "=" + e.MAC
	}
	if op == "add" {
		if list != "" {
			list += ", "
		}
		list += value
	} else {
		entries := strings.Split(list, ",")
		match := -1
		for i, entry := range entries {
			address, _, _ := strings.Cut(strings.TrimSpace(entry), "=")
			if address == e.IP {
				if match >= 0 {
					return "That address appears more than once. Correct the selected list first."
				}
				match = i
			}
		}
		if match < 0 {
			return "That address is missing from the selected list."
		}
		if op == "remove" {
			entries = append(entries[:match], entries[match+1:]...)
		} else {
			old := entries[match]
			entries[match] = strings.Replace(old, strings.TrimSpace(old), value, 1)
		}
		list = strings.TrimSpace(strings.Join(entries, ","))
	}
	if len(list) > 512 {
		return "This change would exceed the 512-character limit. Shorten the selected list."
	}
	d[key] = list
	return ""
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
		fields := append(keys, "csrf", "action")
		if v.Has("network_change") {
			fields = append(fields, "network_change", "network_prefix")
		}
		hasEditor := v.Has("entry_change") || v.Has("network_change")
		if v.Has("original") {
			fields = append(fields, "original")
		}
		if v.Has("entry_change") {
			fields = append(fields, "entry_change", "entry_ip", "entry_mac")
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
		case exactFields(v, fields...):
			if v.Has("original") {
				g.Original = v.Get("original")
				original = savedDraft(g.Original, keys)
				if original == nil {
					deny(w, 400)
					return
				}
			}
			action = v.Get("action")
			restore, restoring := strings.CutPrefix(action, "restore:")
			switch action {
			case "preview-services", "preview-static":
				if original == nil || hasEditor {
					deny(w, 400)
					return
				}
				g.StaticPreview = action == "preview-static"
				if g.StaticPreview && original["wan_mode"] != "static" {
					deny(w, 400)
					return
				}
				g.ServicePreview = action == "preview-services"
			case "review", "download", "inventory", "routes":
			default:
				// savedDraft admits only the exact v1 schema.
				if _, known := original[restore]; !restoring || !known || restore == "version" {
					deny(w, 400)
					return
				}
			}
			draft = backend.Draft{}
			for _, k := range keys {
				draft[k] = v.Get(k)
			}
			if draft["version"] != "1" {
				deny(w, 400)
				return
			}
			if hasEditor {
				if action == "download" {
					deny(w, 400)
					return
				}
				edit := dhcpEdit{v.Get("entry_change"), strings.TrimSpace(v.Get("entry_ip")), strings.TrimSpace(v.Get("entry_mac"))}
				network := networkEdit{v.Get("network_change"), strings.TrimSpace(v.Get("network_prefix"))}
				switch {
				case network != (networkEdit{}) && (restoring || edit != (dhcpEdit{})):
					g.NetworkError = "Finish or clear the network entry before editing DHCP or restoring a setting."
				case network != (networkEdit{}):
					g.NetworkError = network.apply(draft)
				case restoring && edit != (dhcpEdit{}):
					g.EntryError = "Finish or clear the DHCP entry before restoring a setting."
				default:
					g.EntryError = edit.apply(draft)
				}
				if g.NetworkError != "" || g.EntryError != "" {
					g.Entry, g.NetworkEdit = edit, network
					g.Review.Draft = draft
					if original != nil {
						g.compare(original)
					}
					h.render(w, 400, "page", viewData{Title: "Gateway setup", Path: r.URL.Path, Nav: navigation(r.URL.Path), CSRF: s.csrf, Gateway: g})
					return
				}
			}
			if g.ServicePreview || g.StaticPreview {
				for key, value := range original {
					if !gatewayServiceField(key) && !(g.StaticPreview && gatewayStaticField(key, value, draft[key])) {
						draft[key] = value
					}
				}
			} else if restoring {
				draft[restore] = original[restore]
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
			g.groupAssignments()
			g.RouteVPNOverlaps = compareRouteVPN(result.Draft)
			switch action {
			case "inventory":
				g.checkPorts(ctx, h.backend)
			case "routes":
				g.checkRoutes(ctx, h.backend)
			}
		}
		if original != nil {
			g.compare(original)
		}
	}
	h.render(w, status, "page", viewData{Title: "Gateway setup", Path: r.URL.Path, Nav: navigation(r.URL.Path), CSRF: s.csrf, Gateway: g})
}

// Only zones returned by Core are active. Ignore saved fields for a
// disabled DMZ and keep the reviewed v1 lists intact for download.
func (g *gatewayPage) groupAssignments() {
	g.Assignments = make(map[string]dhcpAssignments)
	for _, z := range g.Review.Zones {
		var entries dhcpAssignments
		entries.spans, entries.Capacity = reviewedPool(z.Pool)
		raw := g.Review.Draft[strings.ToLower(z.Name)+"_fixed"]
		for _, item := range strings.Split(raw, ",") {
			ip, mac, reserved := strings.Cut(strings.TrimSpace(item), "=")
			if reserved {
				entries.Reservations = append(entries.Reservations, dhcpReservation{ip, mac})
			} else if ip != "" {
				entries.Exclusions = append(entries.Exclusions, ip)
			}
		}
		g.Assignments[z.Name] = entries
	}
}

func currentGatewayFacts(m *backend.Metadata, s *backend.Section) bool {
	return m != nil && !m.Stopped && backend.Generation(m.Generation) &&
		s != nil && s.State == "ready" && s.Latest == "ready" &&
		s.FactsCompleted != nil && !s.FactsCompleted.IsZero() &&
		!m.AsOf.Before(*s.FactsCompleted) && m.AsOf.Sub(*s.FactsCompleted) <= 30*time.Second
}

// A separate action keeps each review bounded to one observation page.
// Use the same generation but assess each family's evidence independently.
func (g *gatewayPage) checkRoutes(ctx context.Context, api reader) {
	doc, err := api.Read(ctx, "routes", url.Values{"limit": {"500"}})
	g.Routes = []routeReview{{Family: 4}}
	if g.Review.Draft["delegation"] != "" {
		g.Routes = append(g.Routes, routeReview{Family: 6})
	}
	m, p := doc.Observation, doc.Page
	if err != nil || m == nil || m.RoutingTable != 0 || p == nil || p.Offset != 0 || p.Next != nil || p.Total == nil {
		return
	}
	doc.DecodeRows("routes")
	if *p.Total != len(doc.RouteRows) {
		return
	}
	g.Generation = m.Generation
	for i := range g.Routes {
		result := &g.Routes[i]
		section := doc.IPv4
		if result.Family == 6 {
			section = doc.IPv6
		}
		if !currentGatewayFacts(m, section) || section.Count == nil {
			continue
		}
		routes, ok := routePrefixes(doc.RouteRows, result.Family, *section.Count)
		if !ok {
			continue
		}
		overlaps, valid := g.compareSubnets(routes, result.Family)
		if valid {
			result.Observed = utcStamp(*section.FactsCompleted)
			result.Overlaps = overlaps
			result.compareDefaults(doc.RouteRows, g.Review.Draft)
			if result.Family == 4 {
				result.Forwarders = matchForwarderRoutes(doc.RouteRows, g.Review.Draft)
			}
		}
	}
}

// routePrefixes has already checked the complete IPv4 page. Longest
// prefix matches can include reject routes and equal-length alternatives.
func matchForwarderRoutes(rows []backend.Route, d backend.Draft) []forwarderRoutes {
	servers, ok := draftForwarders(d)
	if !ok {
		return nil
	}
	var results []forwarderRoutes
	for _, server := range servers {
		ip, err := netip.ParseAddr(server)
		if err != nil {
			return nil
		}
		result := forwarderRoutes{Address: server}
		longest := -1
		for _, row := range rows {
			if row.Family != 4 {
				continue
			}
			prefix, err := netip.ParsePrefix(row.Destination)
			if err != nil || prefix.Bits() < longest || !prefix.Contains(ip) {
				continue
			}
			if prefix.Bits() > longest {
				longest = prefix.Bits()
				result.Matches = nil
			}
			result.Matches = append(result.Matches, row)
		}
		result.DefaultOnly = longest == 0
		results = append(results, result)
	}
	return results
}

// Compare each observed default independently. Table order does not
// identify the selected route, and a DHCP draft has no static next hop.
func (r *routeReview) compareDefaults(rows []backend.Route, d backend.Draft) {
	// Only IPv4 has a proposed next hop in the v1 draft.
	r.StaticWAN = r.Family == 4 && d["wan_mode"] == "static"
	destination := "0.0.0.0/0"
	if r.Family == 6 {
		destination = "::/0"
	}
	for _, row := range rows {
		if row.Family != r.Family || row.Destination != destination {
			continue
		}
		entry := defaultRoute{Interface: row.Interface, OtherPort: row.Interface != d["wan"]}
		if ip, err := netip.ParseAddr(row.Gateway); err == nil && !ip.IsUnspecified() &&
			!ip.Is4In6() && ip.Is4() == (r.Family == 4) {
			entry.Gateway = ip.String()
			entry.OtherHop = r.StaticWAN && entry.Gateway != d["next_hop"]
		}
		r.Defaults = append(r.Defaults, entry)
	}
}

func routePrefixes(rows []backend.Route, family uint8, expected int) ([]observedPrefix, bool) {
	var routes []observedPrefix
	count := 0
	for _, r := range rows {
		if r.Family != family {
			continue
		}
		// Count the OpenBSD loopback reject entry without treating
		// its mapped prefix as a forwarding path.
		if family == 6 && r.Destination == "::ffff:0.0.0.0/96" && r.DestinationZone == "" &&
			r.Interface == "lo0" && r.Gateway == "::1" && (r.Flags == "UGR" || r.Flags == "UGRS") && r.Priority == 8 {
			count++
			continue
		}
		prefix, err := netip.ParsePrefix(r.Destination)
		if err != nil || prefix.Addr().Is4In6() || prefix.Addr().Is4() != (family == 4) ||
			prefix != prefix.Masked() || r.Interface == "" {
			return nil, false
		}
		count++
		if r.DestinationZone != "" {
			if family != 6 || !prefix.Addr().IsLinkLocalUnicast() && !prefix.Addr().IsMulticast() {
				return nil, false
			}
			continue
		}
		if prefix.Bits() != 0 {
			routes = append(routes, observedPrefix{name: r.Interface, network: prefix})
		}
	}
	return routes, count == expected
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
	domains := make(map[string]uint32, len(doc.InterfaceRows))
	for _, row := range doc.InterfaceRows {
		if _, exists := domains[row.Name]; row.Name == "" || exists {
			return
		}
		domains[row.Name] = row.RoutingDomain
	}
	g.InventoryIssue = ""
	g.Generation = m.Generation
	g.Observed = utcStamp(*s.FactsCompleted)
	d := g.Review.Draft
	for _, key := range []string{"wan", "lan", "dmz"} {
		if key == "dmz" && d["dmz_mode"] != "physical" {
			continue
		}
		_, listed := domains[d[key]]
		g.Ports = append(g.Ports, portMatch{key, strings.ToUpper(key), d[key], listed})
	}
	// Core derives a virtual device name. Only the LAN parent is
	// required as a port, and a name match cannot prove its VLAN settings.
	if d["dmz_mode"] == "tagged" {
		name := "vlan" + d["tag"]
		domain, exists := domains[name]
		g.TaggedDMZ = &taggedDMZReview{Name: name, Parent: d["lan"], Domain: domain, Exists: exists}
	}
	// A static next hop must belong to the upstream router. Include
	// aliases on the WAN port itself, unlike subnet overlap checks.
	var hop netip.Addr
	if d["wan_mode"] == "static" {
		hop, _ = netip.ParseAddr(d["next_hop"])
	}
	// Keep the first exact match per upstream, including local aliases.
	forwarders := map[netip.Addr]bool{}
	if d["dns"] == "forward" {
		for _, v := range strings.Split(d["forwarders"], ",") {
			if ip, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && ip.Is4() {
				forwarders[ip] = true
			}
		}
	}
	// Match reservations only. An exclusion may protect a gateway alias.
	reservations := map[netip.Addr]string{}
	for zone, entries := range g.Assignments {
		for _, r := range entries.Reservations {
			if ip, err := netip.ParseAddr(r.Address); err == nil && ip.Is4() {
				reservations[ip] = zone
			}
		}
	}
	var addresses []observedPrefix
	for _, row := range doc.InterfaceRows {
		for _, a := range row.Addresses {
			ip, err := netip.ParseAddr(a.IP)
			if err != nil || ip.Is4In6() || a.PrefixLength == 0 || int(a.PrefixLength) > ip.BitLen() {
				g.IncompleteAddresses = true
				continue
			}
			if zone, ok := reservations[ip]; ok {
				g.ReservationConflicts = append(g.ReservationConflicts, dhcpConflict{
					Zone: zone, Key: strings.ToLower(zone) + "_fixed", Address: ip.String(), Interface: row.Name, Domain: row.RoutingDomain,
				})
				delete(reservations, ip)
			}
			if ip.Is4() && ip == hop && g.LocalNextHop == nil {
				g.LocalNextHop = &localAddress{ip.String(), row.Name, row.RoutingDomain}
			}
			if forwarders[ip] {
				g.LocalForwarders = append(g.LocalForwarders, localAddress{ip.String(), row.Name, row.RoutingDomain})
				delete(forwarders, ip)
			}
			if ip.Is4() || d["delegation"] != "" {
				addresses = append(addresses, observedPrefix{name: row.Name, network: netip.PrefixFrom(ip, int(a.PrefixLength)), domain: row.RoutingDomain})
			}
		}
	}
	var valid bool
	for _, z := range g.Review.Zones {
		entries := g.Assignments[z.Name]
		if entries.spans == nil {
			g.UnknownPools = append(g.UnknownPools, z.Name)
		} else if match := entries.poolMatch(addresses); match != nil {
			g.PoolConflicts = append(g.PoolConflicts, dhcpConflict{
				Zone: z.Name, Key: strings.ToLower(z.Name) + "_pool", Address: match.network.Addr().String(),
				Interface: match.name, Domain: match.domain,
			})
		}
	}
	g.Overlaps, valid = g.compareSubnets(addresses, 4)
	g.IncompleteAddresses = g.IncompleteAddresses || !valid
	if d["delegation"] != "" {
		extra, ok := g.compareSubnets(addresses, 6)
		g.Overlaps = append(g.Overlaps, extra...)
		g.IncompleteAddresses = g.IncompleteAddresses || !ok
	}
	if !g.IncompleteAddresses {
		g.compareAddresses(domains, addresses)
		if d["wan_mode"] == "dhcp" && d["wan_addr"] == "" {
			g.compareWANNetworks(addresses)
		}
	}
}

// Preserve draft order and collapse equivalent IPv6 spellings.
func reviewedNetworks(list string) []netip.Prefix {
	var networks []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	for raw := range strings.SplitSeq(list, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || p.Bits() == 0 || p.Addr().Is4In6() || p != p.Masked() || seen[p] {
			continue
		}
		seen[p] = true
		networks = append(networks, p)
	}
	return networks
}

// An aggregate route may intentionally contain a VPN destination.
// Keep one example per VPN, preferring an exact match over containment.
func compareRouteVPN(d backend.Draft) []routeVPNOverlap {
	if d["routes"] == "" || d["vpn"] == "" {
		return nil
	}
	routes := reviewedNetworks(d["routes"])
	var overlaps []routeVPNOverlap
	for _, vpn := range reviewedNetworks(d["vpn"]) {
		var example netip.Prefix
		for _, route := range routes {
			if route == vpn {
				example = route
				break
			}
			if !example.IsValid() && route.Overlaps(vpn) {
				example = route
			}
		}
		if example.IsValid() {
			overlaps = append(overlaps, routeVPNOverlap{example.String(), vpn.String()})
		}
	}
	return overlaps
}

// A DHCP uplink may have several addresses. None establishes which
// network the next lease will use. Compare only the observed subnets.
func (g *gatewayPage) compareWANNetworks(rows []observedPrefix) {
	d := g.Review.Draft
	for _, field := range []struct{ key, label string }{{"routes", "Route"}, {"vpn", "VPN"}} {
		for _, network := range reviewedNetworks(d[field.key]) {
			if !network.Addr().Is4() {
				continue
			}
			for _, row := range rows {
				if row.name == d["wan"] && network.Overlaps(row.network) {
					g.WANOverlaps = append(g.WANOverlaps, subnetOverlap{
						Key: field.key, Role: field.label, Network: network.String(),
						Interface: row.name, Observed: row.network.Masked().String(), Domain: row.domain,
					})
					break
				}
			}
		}
	}
}

// Compare host prefixes before masking. Prefer an exact alias over a
// different prefix length on the same IP. Never infer a DHCP lease.
func (g *gatewayPage) compareAddresses(domains map[string]uint32, rows []observedPrefix) {
	d := g.Review.Draft
	for _, role := range []string{"wan", "lan", "dmz"} {
		if role == "dmz" && d["dmz_mode"] == "off" {
			continue
		}
		name := d[role]
		if role == "dmz" && g.TaggedDMZ != nil {
			name = g.TaggedDMZ.Name
		}
		domain, listed := domains[name]
		if !listed {
			continue
		}
		key := role + "_addr"
		label := strings.ToUpper(role)
		item := addressReview{Key: key, Role: label, Interface: name, Proposed: d[key], Domain: domain}
		if item.Proposed != "" {
			want, err := netip.ParsePrefix(item.Proposed)
			if err != nil || !want.Addr().Is4() {
				continue
			}
			item.Proposed = want.String()
			item.Observed = observedHost(rows, name, want)
		}
		g.Addresses = append(g.Addresses, item)
		if role == "wan" || d["delegation"] == "" {
			continue
		}
		for _, zone := range g.Review.Zones {
			if zone.Name != label {
				continue
			}
			if want := g.ipv6Gateway(zone.IPv6); want.IsValid() {
				g.Addresses = append(g.Addresses, addressReview{
					Key: "delegation", Role: label + " IPv6", Interface: name, Domain: domain,
					Proposed: want.String(), Observed: observedHost(rows, name, want),
				})
			}
		}
	}
}

func observedHost(rows []observedPrefix, name string, want netip.Prefix) string {
	var observed string
	for _, row := range rows {
		if row.name == name && row.network.Addr() == want.Addr() {
			observed = row.network.String()
			if row.network == want {
				break
			}
		}
	}
	return observed
}

// Core already removed the gateway, reservations and exclusions.
// Count inclusive ordered spans without expanding them into individual hosts.
func reviewedPool(pool string) ([]poolSpan, uint64) {
	var spans []poolSpan
	var capacity uint64
	for span := range strings.SplitSeq(pool, ",") {
		start, end, pair := strings.Cut(strings.TrimSpace(span), "–")
		if !pair {
			end = start
		}
		first, err := netip.ParseAddr(start)
		last, lastErr := netip.ParseAddr(end)
		if err != nil || lastErr != nil || !first.Is4() || !last.Is4() || last.Less(first) {
			return nil, 0
		}
		if len(spans) > 0 && !spans[len(spans)-1].last.Less(first) {
			return nil, 0
		}
		spans = append(spans, poolSpan{first, last})
		lo, hi := first.As4(), last.As4()
		capacity += uint64(binary.BigEndian.Uint32(hi[:])-binary.BigEndian.Uint32(lo[:])) + 1
	}
	return spans, capacity
}

func (span poolSpan) contains(ip netip.Addr) bool {
	return ip.Is4() && !ip.Less(span.first) && !span.last.Less(ip)
}

func (entries dhcpAssignments) poolMatch(addresses []observedPrefix) *observedPrefix {
	for _, span := range entries.spans {
		for i, a := range addresses {
			ip := a.network.Addr()
			if span.contains(ip) {
				return &addresses[i]
			}
		}
	}
	return nil
}

// Use Core's allocated /64s, never the unused remainder of a delegation.
func (g *gatewayPage) compareSubnets(rows []observedPrefix, family uint8) ([]subnetOverlap, bool) {
	d := g.Review.Draft
	var overlaps []subnetOverlap
	var delegation, lan netip.Prefix
	if family == 6 {
		var err error
		delegation, err = netip.ParsePrefix(d["delegation"])
		if err != nil || !delegation.Addr().Is6() || delegation.Addr().Is4In6() || delegation != delegation.Masked() || delegation.Bits() > 64 {
			return nil, false
		}
	}
	for i, role := range []string{"wan", "lan", "dmz"} {
		key := role + "_addr"
		if role == "dmz" && d["dmz_mode"] == "off" {
			continue
		}
		raw := d[key]
		if family == 6 {
			if role == "wan" {
				continue
			}
			if len(g.Review.Zones) < i || g.Review.Zones[i-1].Name != strings.ToUpper(role) {
				return nil, false
			}
			key, raw = "delegation", g.Review.Zones[i-1].IPv6
		} else if role == "wan" && raw == "" {
			continue
		}
		network, err := netip.ParsePrefix(raw)
		if err != nil || network.Addr().Is4() != (family == 4) {
			return nil, false
		}
		if family == 6 {
			if network.Bits() != 64 || network != network.Masked() || !delegation.Contains(network.Addr()) || network == lan {
				return nil, false
			}
			if role == "lan" {
				lan = network
			}
		}
		assigned := d[role]
		if role == "dmz" && d["dmz_mode"] == "tagged" {
			assigned = "vlan" + d["tag"]
		}
		for _, row := range rows {
			if row.name != assigned && network.Overlaps(row.network) {
				overlaps = append(overlaps, subnetOverlap{
					Key: key, Role: strings.ToUpper(role), Network: network.Masked().String(),
					Interface: row.name, Observed: row.network.Masked().String(), Domain: row.domain,
				})
				break
			}
		}
	}
	return overlaps, true
}

// An opened file may never have passed Core review. Compare only
// recognizable lists, without claiming that a server is reachable.
func draftForwarders(d backend.Draft) ([]string, bool) {
	if d["dns"] == "local" {
		return nil, d["forwarders"] == ""
	}
	if d["dns"] != "forward" {
		return nil, false
	}
	var servers []string
	for item := range strings.SplitSeq(d["forwarders"], ",") {
		server := strings.TrimSpace(item)
		ip, err := netip.ParseAddr(server)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 || len(servers) == 2 || slices.Contains(servers, server) {
			return nil, false
		}
		servers = append(servers, server)
	}
	return servers, true
}

func compareForwarders(original, proposal backend.Draft) dnsChanges {
	if original["dns"] == proposal["dns"] && original["forwarders"] == proposal["forwarders"] {
		return dnsChanges{}
	}
	before, ok := draftForwarders(original)
	after, valid := draftForwarders(proposal)
	if !ok || !valid {
		return dnsChanges{Unknown: true}
	}
	var changes dnsChanges
	for _, server := range before {
		if !slices.Contains(after, server) {
			changes.Removed = append(changes.Removed, server)
		}
	}
	for _, server := range after {
		if !slices.Contains(before, server) {
			changes.Added = append(changes.Added, server)
		}
	}
	return changes
}

func compareDelegation(original backend.Draft, proposed string) *delegationChange {
	raw := original["delegation"]
	if raw == proposed {
		return nil
	}
	if raw == "" {
		return &delegationChange{}
	}
	before, err := netip.ParsePrefix(raw)
	// The opened file may not have passed Core review. A DMZ needs a
	// second /64 within the opened global unicast delegation.
	maxBits := 63
	if original["dmz_mode"] == "off" {
		maxBits = 64
	}
	if err != nil || !before.Addr().Is6() || before.Addr().As16()[0]>>5 != 1 ||
		before != before.Masked() || before.Bits() < 32 || before.Bits() > maxBits {
		return &delegationChange{Unknown: true}
	}
	if next, err := netip.ParsePrefix(proposed); err == nil && before == next {
		return nil
	}
	return &delegationChange{HadPrefix: true}
}

// Only the current draft goes to Core. The browser-supplied comparison
// is descriptive and never establishes the active configuration.
func (g *gatewayPage) compare(original backend.Draft) {
	g.OpenedStaticWAN = original["wan_mode"] == "static"
	g.compareAssignments(original)
	g.compareReservationMoves(original)
	g.DelegationChange = compareDelegation(original, g.Review.Draft["delegation"])
	g.DNSChanges = compareForwarders(original, g.Review.Draft)
	d := g.Review.Draft
	switch d["dmz_mode"] {
	case "tagged":
		g.DMZConnectionChanged = original["dmz_mode"] != "tagged" || original["lan"] != d["lan"] || original["tag"] != d["tag"]
	case "physical":
		g.DMZConnectionChanged = original["dmz_mode"] != "physical" || original["dmz"] != d["dmz"]
	case "off":
		g.DMZConnectionChanged = original["dmz_mode"] == "physical" || original["dmz_mode"] == "tagged"
	}

	// Enabling a zone activates stored defaults even if the raw fields
	// did not change. An unknown original mode cannot establish access.
	if d["dmz_mode"] == "physical" || d["dmz_mode"] == "tagged" {
		wasActive := original["dmz_mode"] == "physical" || original["dmz_mode"] == "tagged"
		g.DMZAccess.LAN = !wasActive || original["lan_dmz"] != d["lan_dmz"]
		g.DMZAccess.Web = !wasActive || original["dmz_web"] != d["dmz_web"]
	}

	var plan lanReconnect
	if original["lan"] != d["lan"] {
		plan.Port = d["lan"]
	}
	if original["lan_addr"] != d["lan_addr"] {
		// The original may be an unvalidated draft. Only use values
		// from the reviewed proposal for reconnection guidance.
		before, err := netip.ParsePrefix(original["lan_addr"])
		after, parseErr := netip.ParsePrefix(d["lan_addr"])
		if parseErr == nil && after.Addr().Is4() {
			if err != nil || before.Addr() != after.Addr() {
				plan.Gateway = after.Addr().String()
			}
			if err != nil || before.Masked() != after.Masked() {
				plan.Network = after.Masked().String()
			}
		}
	}
	if plan != (lanReconnect{}) {
		g.Reconnect = &plan
	}

	for _, group := range g.Groups {
		for _, field := range group.Fields {
			before, after := original[field.Key], g.Review.Draft[field.Key]
			if before != after {
				g.Replacement.classify(field, before, after)
				g.Changes = append(g.Changes, draftChange{field.Key, field.Label, field.display(before), field.display(after)})
			}
		}
	}
}

func reservationMAC(raw string) string {
	mac, err := net.ParseMAC(raw)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return ""
	}
	return mac.String()
}

// The opened DMZ may have been removed in the proposal. Index the
// original zones independently, requiring a unique MAC and address.
func (g *gatewayPage) compareReservationMoves(original backend.Draft) {
	byMAC := make(map[string]reservationLocation)
	counts := make(map[reservationLocation]int)
	for _, zone := range []string{"LAN", "DMZ"} {
		if zone == "DMZ" && original["dmz_mode"] != "physical" && original["dmz_mode"] != "tagged" {
			continue
		}
		for item := range strings.SplitSeq(original[strings.ToLower(zone)+"_fixed"], ",") {
			address, raw, _ := strings.Cut(strings.TrimSpace(item), "=")
			ip, err := netip.ParseAddr(address)
			if err != nil || !ip.Is4() {
				continue
			}
			loc := reservationLocation{zone, address}
			counts[loc]++
			mac := reservationMAC(raw)
			if mac == "" {
				continue
			}
			if _, duplicate := byMAC[mac]; duplicate {
				byMAC[mac] = reservationLocation{}
			} else {
				byMAC[mac] = loc
			}
		}
	}
	for _, zone := range g.Review.Zones {
		for _, r := range g.Assignments[zone.Name].Reservations {
			mac := reservationMAC(r.MAC)
			from := byMAC[mac]
			to := reservationLocation{zone.Name, r.Address}
			if counts[from] != 1 || from == to {
				continue
			}
			g.ReservationMoves = append(g.ReservationMoves, reservationMove{
				MAC: mac, Key: strings.ToLower(zone.Name) + "_fixed", From: from, To: to,
			})
		}
	}
}

// The opened file is a comparison baseline, not evidence of a live lease.
func (g *gatewayPage) compareAssignments(original backend.Draft) {
	for _, zone := range g.Review.Zones {
		if zone.Name == "DMZ" && original["dmz_mode"] != "physical" && original["dmz_mode"] != "tagged" {
			continue
		}
		key := strings.ToLower(zone.Name) + "_fixed"
		if original[key] == "" || original[key] == g.Review.Draft[key] {
			continue
		}
		spans := g.Assignments[zone.Name].spans
		unknown := len(spans) == 0
		type assignment struct {
			excluded bool
			mac      string
		}
		opened := make(map[string]assignment)
		for item := range strings.SplitSeq(original[key], ",") {
			addr, mac, reserved := strings.Cut(strings.TrimSpace(item), "=")
			ip, err := netip.ParseAddr(addr)
			if err != nil || !ip.Is4() {
				unknown = true
				continue
			}
			if _, duplicate := opened[addr]; duplicate {
				opened[addr] = assignment{} // Ambiguous original entry.
				continue
			}
			opened[addr] = assignment{excluded: !reserved, mac: reservationMAC(mac)}
			for _, span := range spans {
				if span.contains(ip) {
					g.Reuse = append(g.Reuse, reuseWarning{zone.Name, key, addr})
					break
				}
			}
		}
		for _, r := range g.Assignments[zone.Name].Reservations {
			before := opened[r.Address]
			after := reservationMAC(r.MAC)
			if after == "" {
				continue
			}
			change := reservationChange{zone.Name, key, r.Address, before.mac, after}
			if before.excluded {
				g.DHCPConversions = append(g.DHCPConversions, change)
			} else if before.mac != "" && before.mac != after {
				g.ReservationChanges = append(g.ReservationChanges, change)
			}
		}
		for _, address := range g.Assignments[zone.Name].Exclusions {
			if before := opened[address].mac; before != "" {
				g.DHCPConversions = append(g.DHCPConversions, reservationChange{zone.Name, key, address, before, ""})
			}
		}
		if unknown {
			g.UnknownReuse = append(g.UnknownReuse, zone.Name)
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
