// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type draftReader struct {
	reader
	calls int
	fail  bool
}

func (f *draftReader) Gateway(_ context.Context, d backend.Draft) (backend.GatewayReview, error) {
	f.calls++
	if f.fail {
		return backend.GatewayReview{}, backend.ErrConnection
	}
	r := backend.GatewayReview{Version: 1, Draft: d}
	if d == nil {
		r.Draft = backend.Draft{"version": "1"}
		for _, g := range gatewayGroups() {
			for _, field := range g.Fields {
				r.Draft[field.Key] = ""
			}
		}
		r.Draft["wan"] = "em0"
	} else if d["lan"] == d["wan"] {
		r.Errors = map[string]string{"lan": "Choose another interface."}
	} else {
		r.Zones = []backend.GatewayZone{{Name: "LAN"}}
		if d["dmz_mode"] == "physical" || d["dmz_mode"] == "tagged" {
			r.Zones = append(r.Zones, backend.GatewayZone{Name: "DMZ"})
		}
	}
	return r, nil
}
func TestGatewayWorkflow(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrfValue := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	const path = "/networks/setup"
	if w := serve(h, request(h, "GET", path, "")); w.Code != 303 || f.calls != 0 {
		t.Fatal("anonymous access")
	}
	w := serve(h, request(h, "GET", path, "", cookie))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Review gateway draft") {
		t.Fatal(w.Code)
	}
	v := url.Values{"version": {"1"}, "action": {"review"}, "csrf": {"invalid"}}
	for _, g := range gatewayGroups() {
		for _, field := range g.Fields {
			v.Set(field.Key, "")
		}
	}
	post := func() (int, string) {
		r := serve(h, request(h, "POST", path, v.Encode(), cookie))
		return r.Code, r.Body.String()
	}
	if code, _ := post(); code != 403 || f.calls != 1 {
		t.Fatal("missing CSRF refused too late")
	}
	v.Set("csrf", csrfValue)
	v.Set("lan", "em0")
	v.Set("wan", "em0")
	v.Set("vpn", "<script>bad()</script>")
	code, body := post()
	if code != 200 || !strings.Contains(body, "Choose another interface.") || strings.Contains(body, "<script>bad()") || strings.Contains(body, "Download reviewed") || !strings.Contains(body, "aria-invalid") {
		t.Fatal("invalid draft")
	}
	v.Set("lan", "em1")
	code, body = post()
	if code != 200 || !strings.Contains(body, "Download reviewed") || !strings.Contains(body, "Proposed network settings") {
		t.Fatal("review")
	}
	v.Set("action", "download")
	if w = serve(h, request(h, "POST", path, v.Encode(), cookie)); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") || strings.Contains(w.Body.String(), csrfValue) {
		t.Fatal("unsafe export")
	}
	f.fail = true
	code, body = post()
	if code != 502 || strings.Contains(body, "Proposed network settings") || !strings.Contains(body, "em1") {
		t.Fatal("lost draft or stale report")
	}
	v.Add("lan", "em2")
	if code, _ = post(); code != 403 {
		t.Fatal("duplicate accepted")
	}
}

func TestReopenGatewayDraft(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	const path = "/networks/setup"
	post := func(raw, key string) (int, string) {
		form := url.Values{"csrf": {key}, "draft": {raw}}
		w := serve(h, request(h, "POST", path, form.Encode(), cookie))
		return w.Code, w.Body.String()
	}
	d := backend.Draft{"version": "1"}
	for _, g := range gatewayGroups() {
		for _, field := range g.Fields {
			d[field.Key] = ""
			if len(field.Choices) > 0 {
				d[field.Key] = field.Choices[0].Key
			}
		}
	}
	d["wan"], d["lan"], d["lease"] = "em0", "em2", "24"
	b, _ := json.Marshal(d)
	raw := string(b)
	if code, _ := post(raw, "invalid"); code != 403 || f.calls != 0 {
		t.Fatal("invalid CSRF reached Core")
	}
	for _, bad := range []string{raw + raw, strings.Replace(raw, "{", `{"wan":"em9",`, 1), `{"version":"1"}`, strings.Repeat(" ", 8192) + raw} {
		if code, body := post(bad, csrf); code != 400 || f.calls != 0 || !strings.Contains(body, "Open a saved draft") || strings.Contains(body, "Download reviewed JSON") {
			t.Fatal("expected recoverable refusal", code)
		}
	}
	if code, body := post(raw, csrf); code != 200 || !strings.Contains(body, `name="lease" value="24"`) || !strings.Contains(body, "Download reviewed JSON") || f.calls != 1 {
		t.Fatal("missing reviewed draft", code)
	}
	if code, body := post(strings.Replace(raw, "em2", "em0", 1), csrf); code != 200 || !strings.Contains(body, "Choose another interface.") || strings.Contains(body, "Download reviewed JSON") {
		t.Fatal("missing field correction", code)
	}
}

func TestGatewayDraftComparison(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	post := func(v url.Values, want int) string {
		v.Set("csrf", csrf)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
		return w.Body.String()
	}
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["lease"], d["dns"] = "em1", "12", "local"
	d["lan_addr"] = "192.168.50.1/24"
	original := func(body string) string {
		t.Helper()
		_, form, ok := strings.Cut(body, `id="gateway-form"`)
		_, tail, found := strings.Cut(form, `name="original" value="`)
		value, _, end := strings.Cut(tail, `"`)
		if !ok || !found || !end {
			t.Fatal("missing comparison in edit form")
		}
		return html.UnescapeString(value)
	}
	raw, _ := json.MarshalIndent(d, "", "  ")
	// Tabs expand to three bytes each during form encoding.
	body := post(url.Values{"draft": {strings.Repeat("\t", 6000) + string(raw)}}, 200)
	if !strings.Contains(body, `name="original"`) || !strings.Contains(body, "No changes since opening") {
		t.Fatal("missing original draft")
	}
	v := url.Values{"original": {original(body)}, "action": {"review"}}
	for k, val := range d {
		v.Set(k, val)
	}
	v.Set("lan", "em0")
	v.Set("lease", "6")
	v.Set("dns", "forward")
	v.Set("forwarders", "192.0.2.1")
	body = post(v, 200)
	if !strings.Contains(body, `name="original"`) || strings.Contains(body, "Changes since opening") {
		t.Fatal("lost original during correction or showed invalid review")
	}
	v.Set("lan", "em1")
	v.Set("original", original(body))
	body = post(v, 200)
	for _, s := range []string{"Changes since opening", "Lease duration in hours", "Before</dt><dd>12", "After</dt><dd>6", "Local DNSSEC validation", "Forward to external DNS", "Before</dt><dd>Blank"} {
		if !strings.Contains(body, s) {
			t.Fatal("missing", s)
		}
	}
	const restoreLease = `value="restore:lease"`
	if !strings.Contains(body, restoreLease) || strings.Contains(body, `value="restore:lan"`) || strings.Index(body, restoreLease) < strings.Index(body, `value="review"`) {
		t.Fatal("missing changed-field restore or unsafe default submit")
	}
	v.Set("action", "restore:lease")
	v.Set("entry_change", "")
	v.Set("entry_ip", "")
	v.Set("entry_mac", "")
	v.Set("lan", "em3")
	restored := post(v, 200)
	for _, want := range []string{`name="lease" value="12"`, `name="lan" value="em3"`, `value="restore:dns"`, "Download reviewed JSON"} {
		if !strings.Contains(restored, want) {
			t.Fatal("restore lost edit", want)
		}
	}
	if strings.Contains(restored, restoreLease) || original(restored) != v.Get("original") {
		t.Fatal("restore changed baseline")
	}
	v.Set("lan", "em0")
	if invalid := post(v, 200); !strings.Contains(invalid, "Choose another interface") || strings.Contains(invalid, "Download reviewed JSON") || !strings.Contains(invalid, `value="restore:lan"`) {
		t.Fatal("restore bypassed Core or lost correction")
	}
	v.Set("lan", "em1")
	callsBefore := f.calls
	v.Set("entry_change", "add_lan")
	v.Set("entry_ip", "192.168.50.8")
	if pending := post(v, 400); !strings.Contains(pending, restoreLease) || !strings.Contains(pending, "Finish or clear") || !strings.Contains(pending, `value="192.168.50.8"`) || !strings.Contains(pending, `name="lease" value="6"`) {
		t.Fatal("mixed restore and list edit")
	}
	v.Del("entry_change")
	v.Del("entry_ip")
	v.Del("entry_mac")
	for _, bad := range []string{"restore:version", "restore:unknown", "restore:"} {
		v.Set("action", bad)
		post(v, 400)
	}
	v.Set("action", "restore:lease")
	baseline := v.Get("original")
	v.Del("original")
	post(v, 400)
	v.Set("original", baseline)
	if f.calls != callsBefore {
		t.Fatal("invalid restore reached Core")
	}
	v.Set("action", "review")
	const plan = "Plan LAN reconnection"
	if strings.Contains(body, plan) {
		t.Fatal("service-only edit changed LAN")
	}
	v.Set("lan", "em3")
	v.Set("dmz_mode", "tagged")
	v.Set("tag", "20")
	body = post(v, 200)
	for _, want := range []string{plan, `href="#field-lan"`, "Check the switch port for em3", "DMZ tag 20"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing port guidance", want)
		}
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.2/24")
	body = post(v, 200)
	if !strings.Contains(body, "Proposed gateway 192.168.50.2") || strings.Contains(body, "Check client addressing") || strings.Contains(body, "Check the switch port") {
		t.Fatal("gateway-only edit")
	}
	v.Set("lan_addr", "192.168.50.1/25")
	body = post(v, 200)
	if !strings.Contains(body, "Check client addressing for 192.168.50.0/25") || !strings.Contains(body, `href="#field-lan_addr"`) || strings.Contains(body, "Proposed gateway") {
		t.Fatal("prefix-only edit")
	}
	v.Set("lan_addr", "192.168.70.1/24")
	body = post(v, 200)
	if !strings.Contains(body, "Proposed gateway 192.168.70.1") || !strings.Contains(body, "Check client addressing for 192.168.70.0/24") {
		t.Fatal("renumbered LAN")
	}
	v.Set("lan", "em0")
	if strings.Contains(post(v, 200), plan) {
		t.Fatal("invalid draft produced guidance")
	}
	v.Set("lan", "em1")
	v.Set("action", "download")
	var downloaded backend.Draft
	if json.Unmarshal([]byte(post(v, 200)), &downloaded) != nil || len(downloaded) != len(d) || downloaded["lease"] != "6" || downloaded["lan_addr"] != "192.168.70.1/24" {
		t.Fatal("unexpected download")
	}
	v.Set("action", "review")
	for k, val := range d {
		v.Set(k, val)
	}
	if !strings.Contains(post(v, 200), "No changes since opening") {
		t.Fatal("unexpected change")
	}
	calls := f.calls
	v.Set("original", string(raw)+"{}")
	post(v, 400)
	if f.calls != calls {
		t.Fatal("ambiguous original reached Core")
	}
}

func TestGatewayInventory(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	count := 2
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	doc := backend.Document{
		Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.1", AsOf: at},
		Section:     &backend.Section{State: "ready", Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
		Page:        &backend.Page{Limit: 500, Total: &count, Items: json.RawMessage(`[{"name":"em0"},{"name":"em1"}]`)},
	}
	reads := 0
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		reads++
		if resource != "interfaces" || q.Encode() != "limit=500" {
			t.Fatal("unexpected lookup", resource, q)
		}
		return doc, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"action": {"inventory"}, "csrf": {csrf}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("wan", "em0")
	v.Set("wan_mode", "dhcp")
	v.Set("lan", "em1")
	v.Set("dmz", "em2")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_addr", "192.168.60.1/24")
	v.Set("dmz_mode", "physical")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	body := submit()
	for _, want := range []string{"WAN · em0", "Listed", "DMZ · em2", "Not listed", `href="#field-dmz"`, doc.Observation.Generation} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	v.Set("dmz_mode", "tagged")
	v.Set("tag", "20")
	if s := submit(); strings.Contains(s, "DMZ · em2") || !strings.Contains(s, "LAN · em1") ||
		!strings.Contains(s, "vlan20 is absent") || strings.Contains(s, "Not listed") {
		t.Fatal("tagged DMZ needs only the parent")
	}
	count = 4
	doc.Page.Items = json.RawMessage(`[
 {"name":"em0","addresses":[{"ip":"2001:db8::1","prefix_length":64}]},
 {"name":"em1","addresses":[{"ip":"192.168.50.2","prefix_length":24},{"ip":"192.168.50.1","prefix_length":24}]},
 {"name":"vlan20","routing_domain":4,"addresses":[{"ip":"192.168.60.1","prefix_length":25}]},
 {"name":"em3","routing_domain":7,"addresses":[{"ip":"192.168.50.129","prefix_length":25},{"ip":"192.168.61.1","prefix_length":23}]}]`)
	body = submit()
	for _, want := range []string{"vlan20 already exists in routing domain 4", "em1", `href="#field-tag"`, "Check its parent and tag", `href="#field-lan_addr"`, "192.168.50.128/25", "192.168.60.0/23", "em3", "routing domain 7", "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing observed overlap", want)
		}
	}
	for _, want := range []string{"192.168.50.1/24 matches an address on em1", "192.168.60.1/24 differs from 192.168.60.1/25 on vlan20", "No WAN address supplied"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing address comparison", want)
		}
	}
	v.Set("dmz_mode", "off")
	if s := submit(); strings.Contains(s, "192.168.60.0/23") || strings.Contains(s, "Tagged DMZ interface") || strings.Contains(s, "on vlan20") {
		t.Fatal("inactive DMZ checked")
	}
	count = 2
	doc.Page.Items = json.RawMessage(`[{"name":"em1","addresses":[{"ip":"192.168.50.2","prefix_length":24}]},{"name":"em0","addresses":[{"ip":"198.51.100.5","prefix_length":24}]}]`)
	if body := submit(); strings.Contains(body, "Subnet overlap on another interface") || !strings.Contains(body, "192.168.50.1/24 was not observed on em1") || strings.Contains(body, "198.51.100.5") {
		t.Fatal("reported own assignment or inferred WAN")
	}
	v.Set("wan_addr", "198.51.100.5/24")
	if !strings.Contains(submit(), "198.51.100.5/24 matches an address on em0") {
		t.Fatal("missing supplied WAN address")
	}
	doc.Page.Items = json.RawMessage(`[{"name":"em1"},{"name":"em0","addresses":[{"ip":"192.168.50.1","prefix_length":64}]}]`)
	if body := submit(); !strings.Contains(body, "Cannot compare IPv4") || strings.Contains(body, "IPv4 addresses on selected interfaces") {
		t.Fatal("invalid prefix presented as usable")
	}
	v.Set("dmz_mode", "tagged")
	unknown := func() {
		t.Helper()
		if s := submit(); strings.Contains(s, "IPv4 addresses on selected interfaces") || strings.Contains(s, "Tagged DMZ interface") || strings.Contains(s, "Not listed") || strings.Contains(s, "WAN · em0") || !strings.Contains(s, "Download reviewed JSON") || !strings.Contains(s, "Cannot compare") {
			t.Fatal("unavailable inventory produced a conclusion or lost the draft")
		}
	}
	doc.Section.State = "stale"
	unknown()
	doc.Section.State = "ready"
	doc.Observation.Stopped = true
	unknown()
	doc.Observation.Stopped = false
	count = 3
	unknown()
	doc.Section = nil
	unknown()
	v.Set("lan", "em0")
	submit()
	v.Set("lan", "em1")
	v.Set("action", "review")
	submit()
	v.Set("action", "download")
	submit()
	if reads != 11 {
		t.Fatal("unexpected inventory reads", reads)
	}
}

func TestGatewayRouteReview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count, total := 4, 5
	doc := backend.Document{
		Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.2", AsOf: at},
		IPv4:        &backend.Section{State: "ready", Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
		Page: &backend.Page{Limit: 500, Total: &total, Items: json.RawMessage(`[
 {"family":4,"destination":"0.0.0.0/0","interface":"em0"},
 {"family":4,"destination":"192.168.50.0/24","interface":"em1"},
 {"family":4,"destination":"192.168.60.0/24","interface":"vlan20"},
 {"family":4,"destination":"192.168.50.128/25","interface":"wg0"},
 {"family":6,"destination":"2001:db8::/32","interface":"em0"}]`)},
	}
	calls := 0
	var failure error
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		calls++
		if resource != "routes" || q.Encode() != "limit=500" {
			t.Fatal(resource, q)
		}
		return doc, failure
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"action": {"routes"}, "csrf": {csrf}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "tagged")
	v.Set("tag", "20")
	v.Set("dmz_addr", "192.168.60.1/24")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost review", w.Code)
		}
		return w.Body.String()
	}
	body := submit()
	for _, want := range []string{"192.168.50.128/25", "wg0", `href="#field-lan_addr"`, "/networks/routes?generation=" + doc.Observation.Generation} {
		if !strings.Contains(body, want) {
			t.Fatal("missing route", want)
		}
	}
	if strings.Contains(body, "0.0.0.0/0") || strings.Contains(body, `href="#field-dmz_addr"`) {
		t.Fatal("unexpected route")
	}
	unknown := func() {
		t.Helper()
		if body := submit(); !strings.Contains(body, "Cannot compare IPv4 routes") || strings.Contains(body, "wg0") {
			t.Fatal("unavailable routes used")
		}
	}
	count = 3
	unknown()
	count = 4
	doc.IPv4.State = "stale"
	unknown()
	doc.IPv4.State = "ready"
	doc.Observation.RoutingTable = 1
	unknown()
	doc.Observation.RoutingTable = 0
	total = 6
	unknown()
	total = 5
	failure = backend.ErrConnection
	unknown()
	v.Set("action", "review")
	submit()
	v.Set("action", "routes")
	v.Set("lan", "em0")
	serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
	if calls != 6 {
		t.Fatal("extra route request", calls)
	}
}

type delegatedReader struct {
	*draftReader
}

func (f delegatedReader) Gateway(ctx context.Context, d backend.Draft) (backend.GatewayReview, error) {
	report, err := f.draftReader.Gateway(ctx, d)
	if d["delegation"] != "" && len(report.Errors) == 0 {
		report.Zones = []backend.GatewayZone{{Name: "LAN", IPv6: "2001:db8:10::/64"}, {Name: "DMZ", IPv6: "2001:db8:10:1::/64"}}
	}
	return report, err
}

func TestGatewayDelegatedNetworks(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	earlier := at.Add(-5 * time.Second)
	section := func(n int, stamp time.Time) *backend.Section {
		return &backend.Section{State: "ready", Latest: "ready", FactsStarted: &stamp, FactsCompleted: &stamp, Count: &n}
	}
	v4, v6 := section(1, at), section(6, earlier)
	calls := 0
	f := delegatedReader{&draftReader{reader: readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		calls++
		doc := backend.Document{Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.3", AsOf: at}, Page: &backend.Page{Limit: 500}}
		total := 7
		switch resource {
		case "routes":
			doc.IPv4, doc.IPv6 = v4, v6
			doc.Page.Items = json.RawMessage(`[
 {"family":4,"destination":"192.168.50.128/25","interface":"wg4"},
 {"family":6,"destination":"::/0","interface":"em0","gateway":"fe80::1%em0"},
 {"family":6,"destination":"::/0","interface":"em3","gateway":"2001:db8::1"},
 {"family":6,"destination":"::ffff:0.0.0.0/96","interface":"lo0","gateway":"::1","flags":"UGRS","priority":8},
 {"family":6,"destination":"2001:db8:10:1::/64","interface":"vlan20"},
 {"family":6,"destination":"2001:db8:10:7::/64","interface":"unused0"},
 {"family":6,"destination":"2001:db8:10::/80","interface":"wg6"}]`)
		case "interfaces":
			total = 3
			doc.Section = section(total, at)
			doc.Page.Items = json.RawMessage(`[
 {"name":"em1","addresses":[{"ip":"fe80::1","prefix_length":64},{"ip":"2001:db8:10::1","prefix_length":64}]},
 {"name":"vlan20","routing_domain":7,"addresses":[{"ip":"2001:db8:10:1::1","prefix_length":80}]},
 {"name":"em3","addresses":[{"ip":"2001:db8:10:1::8","prefix_length":64}]}]`)
		default:
			t.Fatal(resource)
		}
		doc.Page.Total = &total
		return doc, nil
	})}}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"action": {"routes"}, "csrf": {csrf}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("wan_mode", "static")
	v.Set("wan_addr", "192.0.2.2/24")
	v.Set("next_hop", "192.0.2.1")
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "tagged")
	v.Set("tag", "20")
	v.Set("dmz_addr", "192.168.60.1/24")
	v.Set("delegation", "2001:db8:10::/56")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	body := submit()
	for _, want := range []string{"IPv6 default routes", "fe80::1%em0 on em0", "2001:db8::1 on em3", `href="#field-wan"`, "Matches the proposed WAN interface"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing IPv6 default", want)
		}
	}
	if strings.Contains(body, `href="#field-next_hop"`) || strings.Contains(body, "Matches the proposed WAN and upstream gateway") {
		t.Fatal("IPv6 compared with IPv4 next hop")
	}
	if !strings.Contains(body, `href="#field-delegation"`) || !strings.Contains(body, "wg6") || !strings.Contains(body, "wg4") || !strings.Contains(body, utcStamp(earlier)) || strings.Contains(body, "unused0") || strings.Contains(body, "vlan20") {
		t.Fatal("incorrect delegated route review")
	}
	v6.State = "stale"
	if b := submit(); !strings.Contains(b, "Cannot compare IPv6 routes") || strings.Contains(b, "wg6") || strings.Contains(b, "IPv6 default routes") || !strings.Contains(b, "wg4") {
		t.Fatal("stale IPv6")
	}
	v6.State = "ready"
	v4.State = "stale"
	if b := submit(); !strings.Contains(b, "Cannot compare IPv4 routes") || strings.Contains(b, "wg4") || !strings.Contains(b, "wg6") || !strings.Contains(b, "IPv6 default routes") {
		t.Fatal("stale IPv4")
	}
	v.Set("action", "inventory")
	if b := submit(); !strings.Contains(b, "DMZ · 2001:db8:10:1::/64") || !strings.Contains(b, "on em3") || strings.Contains(b, "LAN · 2001:db8:10::/64") {
		t.Fatal("incorrect delegated address review")
	}
	body = submit()
	for _, want := range []string{"2001:db8:10::1/64 matches an address on em1", "2001:db8:10:1::1/64 differs from 2001:db8:10:1::1/80 on vlan20 (routing domain 7)", `href="#field-delegation">DMZ IPv6 address`} {
		if !strings.Contains(body, want) {
			t.Fatal("missing IPv6 host comparison", want)
		}
	}
	v.Set("dmz_mode", "physical")
	v.Set("dmz", "em3")
	v.Set("tag", "")
	if b := submit(); !strings.Contains(b, "2001:db8:10:1::1/64 was not observed on em3") {
		t.Fatal("used an address on another interface")
	}
	v.Set("delegation", "")
	if b := submit(); strings.Contains(b, "DMZ IPv6 address") || strings.Contains(b, "LAN IPv6 address") {
		t.Fatal("address comparison without delegation")
	}
	v.Set("action", "routes")
	if b := submit(); strings.Contains(b, "wg6") || strings.Contains(b, "IPv6 routes") || strings.Contains(b, "IPv6 default routes") || calls != 8 {
		t.Fatal("unexpected delegated check")
	}
}

func TestGatewayDHCPEntries(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"review"}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lease", "24")
	v.Set("dmz_mode", "physical")
	v.Set("lan_fixed", "192.168.50.10")
	v.Set("entry_change", "add_lan")
	v.Set("entry_ip", "192.168.50.110")
	v.Set("entry_mac", "02:00:00:00:00:10")
	post := func(want int) string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != want {
			t.Fatalf("got %d, want %d", w.Code, want)
		}
		return w.Body.String()
	}
	const added = "192.168.50.10, 192.168.50.110=02:00:00:00:00:10"
	if body := post(200); !strings.Contains(body, added) || !strings.Contains(body, `name="lease" value="24"`) || !strings.Contains(body, "Download reviewed JSON") {
		t.Fatal("lost reservation or draft")
	}
	v.Set("lan_fixed", added)
	v.Set("action", "download")
	post(400)
	v.Del("entry_change")
	v.Del("entry_ip")
	v.Del("entry_mac")
	var saved backend.Draft
	if json.Unmarshal([]byte(post(200)), &saved) != nil || len(saved) != len(start.Draft) || saved["lan_fixed"] != added || saved["lease"] != "24" {
		t.Fatal("unexpected download")
	}
	v.Set("action", "review")
	v.Set("entry_change", "add_dmz")
	v.Set("entry_ip", "192.168.60.101")
	v.Set("entry_mac", "")
	if body := post(200); !strings.Contains(body, `name="dmz_fixed" value="192.168.60.101"`) || !strings.Contains(body, added) {
		t.Fatal("missing exclusion")
	}
	v.Set("dmz_fixed", "192.168.60.101")
	v.Set("entry_change", "update_dmz")
	v.Set("entry_mac", "02:00:00:00:00:22")
	if body := post(200); !strings.Contains(body, `name="dmz_fixed" value="192.168.60.101=02:00:00:00:00:22"`) || !strings.Contains(body, added) || !strings.Contains(body, `value="update_dmz"`) {
		t.Fatal("DMZ conversion lost another entry or control")
	}
	v.Set("entry_change", "update_lan")
	v.Set("entry_ip", "192.168.50.110")
	if body := post(200); !strings.Contains(body, "192.168.50.10, 192.168.50.110=02:00:00:00:00:22") || !strings.Contains(body, `name="lease" value="24"`) || !strings.Contains(body, `value="update_lan"`) {
		t.Fatal("reservation update changed order or lost lease")
	}
	v.Set("entry_mac", "")
	if body := post(200); !strings.Contains(body, `name="lan_fixed" value="192.168.50.10, 192.168.50.110"`) {
		t.Fatal("reservation did not become an exclusion")
	}
	callsBeforeUpdate := f.calls
	for _, list := range []string{added + ", 192.168.50.110", strings.Repeat("1", 490) + ", 192.168.50.110"} {
		v.Set("lan_fixed", list)
		v.Set("entry_mac", "02:00:00:00:00:22")
		if body := post(400); !strings.Contains(body, list) || !strings.Contains(body, `value="update_lan" selected`) || f.calls != callsBeforeUpdate {
			t.Fatal("failed update changed the draft or reached Core")
		}
	}
	v.Set("lan_fixed", added)
	v.Set("entry_mac", "")
	v.Set("entry_change", "remove_lan")
	v.Set("entry_ip", "192.168.50.110")
	if body := post(200); !strings.Contains(body, `name="lan_fixed" value="192.168.50.10"`) || strings.Contains(body, added) {
		t.Fatal("incorrect removal")
	}
	calls := f.calls
	v.Set("dmz_mode", "off")
	for _, tc := range []struct{ change, ip string }{
		{"update_lan", "192.168.50.11"}, {"update_dmz", "192.168.60.101"},
		{"remove_lan", "192.168.50.11"}, {"add_dmz", "192.168.60.20"}, {"add_lan", "192.168.50.3,192.168.50.4"}, {"add_wan", "192.168.50.5"}, {"", "192.168.50.5"},
	} {
		v.Set("entry_change", tc.change)
		v.Set("entry_ip", tc.ip)
		body := post(400)
		if strings.Contains(body, "Download reviewed JSON") || !strings.Contains(body, added) || !strings.Contains(body, tc.ip) {
			t.Fatal("lost invalid edit", tc)
		}
	}
	v.Set("entry_change", "add_lan")
	v.Set("entry_mac", "02:00:00:00:00:10,192.168.50.3")
	post(400)
	v.Set("entry_mac", "")
	v.Set("lan_fixed", strings.Repeat("1", 510))
	post(400)
	v.Add("entry_ip", "192.168.50.5")
	post(403)
	if f.calls != calls {
		t.Fatal("invalid edit reached Core")
	}
}

func TestGatewayResolverReview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count := 1
	state := "ready"
	reads := 0
	f := delegatedReader{&draftReader{reader: readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		reads++
		if resource != "interfaces" || q.Encode() != "limit=500" {
			t.Fatal(resource, q)
		}
		return backend.Document{
			Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.1", AsOf: at},
			Section:     &backend.Section{State: state, Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
			Page:        &backend.Page{Limit: 500, Total: &count, Items: json.RawMessage(`[{"name":"em1","routing_domain":3,"addresses":[{"ip":"192.168.50.1","prefix_length":24},{"ip":"192.168.50.9","prefix_length":24}]}]`)},
		}, nil
	})}}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"inventory"}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "physical")
	v.Set("dmz", "em2")
	v.Set("dmz_addr", "192.168.60.1/24")
	v.Set("delegation", "2001:db8:10::/56")
	v.Set("dns", "forward")
	v.Set("forwarders", "192.168.50.8, 192.168.50.9")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	checkProposed := func(body string) {
		t.Helper()
		if !strings.Contains(body, "This review does not check whether clients can reach DNS or NTP.") ||
			strings.Contains(body, "DNS and NTP listen on") {
			t.Fatal("service review must distinguish proposed addresses from availability")
		}
	}
	body := submit()
	checkProposed(body)
	for _, want := range []string{"2001:db8:10::1", "2001:db8:10:1::1", `href="#field-forwarders"`, "192.168.50.9 on em1", "routing domain 3", "encrypted DNS", "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	noWarning := func() {
		t.Helper()
		page := submit()
		checkProposed(page)
		if strings.Contains(page, `href="#field-forwarders"`) {
			t.Fatal("unexpected forwarder warning")
		}
	}
	state = "stale"
	noWarning()
	state = "ready"
	v.Set("forwarders", "192.168.50.8")
	noWarning()
	v.Set("forwarders", "192.168.50.9")
	v.Set("action", "review")
	noWarning()
	v.Set("action", "download")
	var draft backend.Draft
	if json.Unmarshal([]byte(submit()), &draft) != nil || len(draft) != len(start.Draft) || draft["forwarders"] != "192.168.50.9" || reads != 3 {
		t.Fatal("unexpected data or lookup")
	}
	v.Set("action", "inventory")
	v.Set("dns", "local")
	v.Set("forwarders", "")
	v.Set("delegation", "")
	body = submit()
	checkProposed(body)
	if reads != 4 {
		t.Fatalf("expected four inventory reads, got %d", reads)
	}
	if strings.Contains(body, "2001:db8:10::1") || strings.Contains(body, "#field-forwarders") {
		t.Fatal("unconfigured service shown")
	}
}

func TestGatewayDHCPAssignmentReview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count, reads := 1, 0
	state := "ready"
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, q url.Values) (backend.Document, error) {
		reads++
		if resource != "interfaces" || q.Encode() != "limit=500" {
			t.Fatal(resource, q)
		}
		return backend.Document{
			Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.1", AsOf: at},
			Section:     &backend.Section{State: state, Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
			Page:        &backend.Page{Limit: 500, Total: &count, Items: json.RawMessage(`[{"name":"em1","routing_domain":3,"addresses":[{"ip":"192.168.50.1","prefix_length":24},{"ip":"192.168.50.9","prefix_length":24},{"ip":"192.168.60.7","prefix_length":24}]}]`)},
		}, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"inventory"}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "off")
	v.Set("dmz_fixed", "192.168.60.7=02:00:00:00:00:07")
	const entries = "192.168.50.8, 192.168.50.9=02:00:00:00:00:09"
	v.Set("lan_fixed", entries)
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	body := submit()
	for _, want := range []string{"Reservations (1)", "Exclusions (1)", "192.168.50.9 on em1", "routing domain 3", `href="#field-lan_fixed"`, "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(body, "192.168.60.7 on em1") {
		t.Fatal("inactive DMZ")
	}
	v.Set("dmz_mode", "physical")
	v.Set("dmz", "em2")
	v.Set("dmz_addr", "192.168.60.1/24")
	if b := submit(); !strings.Contains(b, `href="#field-dmz_fixed"`) || !strings.Contains(b, "192.168.60.7 on em1") {
		t.Fatal("missing DMZ conflict")
	}
	v.Set("dmz_mode", "off")
	const warning = "Possible DHCP address conflict"
	state = "stale"
	if strings.Contains(submit(), warning) {
		t.Fatal("stale warning")
	}
	state = "ready"
	v.Set("lan_fixed", "192.168.50.9, 192.168.50.8=02:00:00:00:00:08")
	if strings.Contains(submit(), warning) {
		t.Fatal("exclusion or neighbor flagged")
	}
	v.Set("lan_fixed", entries)
	v.Set("action", "review")
	if b := submit(); strings.Contains(b, warning) || !strings.Contains(b, "Reservations (1)") {
		t.Fatal("offline review")
	}
	v.Set("action", "download")
	var d backend.Draft
	if json.Unmarshal([]byte(submit()), &d) != nil || d["lan_fixed"] != entries || len(d) != len(start.Draft) || reads != 4 {
		t.Fatal("download or extra reads")
	}
}

type poolReviewReader struct {
	*draftReader
	pool string
}

func (f *poolReviewReader) Gateway(ctx context.Context, d backend.Draft) (backend.GatewayReview, error) {
	r, err := f.draftReader.Gateway(ctx, d)
	if len(r.Zones) == 2 {
		r.Zones[0].Pool = f.pool
		r.Zones[1].Pool = "192.168.60.7"
	}
	return r, err
}

func TestGatewayDynamicPoolReview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count := 1
	state := "ready"
	f := &poolReviewReader{draftReader: &draftReader{reader: readerFunc(func(_ context.Context, route string, _ url.Values) (backend.Document, error) {
		if route != "interfaces" {
			t.Fatal(route)
		}
		return backend.Document{
			Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.1", AsOf: at},
			Section:     &backend.Section{State: state, Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
			Page:        &backend.Page{Limit: 500, Total: &count, Items: json.RawMessage(`[{"name":"em1","routing_domain":3,"addresses":[{"ip":"192.168.50.110","prefix_length":24},{"ip":"192.168.60.7","prefix_length":24}]}]`)},
		}, nil
	})}}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"inventory"}}
	for k, value := range start.Draft {
		v.Set(k, value)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "physical")
	v.Set("dmz", "em2")
	v.Set("dmz_addr", "192.168.60.1/24")
	submit := func(pool string) string {
		t.Helper()
		f.pool = pool
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost draft", w.Code)
		}
		return w.Body.String()
	}
	const lan = `href="#field-lan_pool"`
	for _, pool := range []string{"192.168.50.100–192.168.50.110", "192.168.50.110–192.168.50.199", "192.168.50.100–192.168.50.199"} {
		body := submit(pool)
		for _, want := range []string{lan, `href="#field-dmz_pool"`, "192.168.50.110 on em1", "192.168.60.7 on em1", "routing domain 3"} {
			if !strings.Contains(body, want) {
				t.Fatal("missing pool warning", want)
			}
		}
	}
	v.Set("lan_fixed", "192.168.50.110")
	if strings.Contains(submit("192.168.50.100–192.168.50.109, 192.168.50.111–192.168.50.199"), lan) {
		t.Fatal("excluded address still flagged")
	}
	if body := submit("192.168.50.110, unknown"); strings.Contains(body, lan) || !strings.Contains(body, "Cannot compare the LAN DHCP pool") {
		t.Fatal("partial pool comparison")
	}
	state = "stale"
	if strings.Contains(submit("192.168.50.110"), lan) {
		t.Fatal("stale pool warning")
	}
	v.Set("action", "review")
	body := submit("192.168.50.100–192.168.50.109, 192.168.50.111–192.168.50.199")
	for _, want := range []string{"99 dynamic addresses", "1 dynamic address<", "Active leases are unknown"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing offline capacity", want)
		}
	}
	v.Set("lan_fixed", "")
	v.Set("lan_addr", "10.0.0.1/8")
	if !strings.Contains(submit("10.0.0.2–10.255.255.254"), "16777213 dynamic addresses") {
		t.Fatal("large range")
	}
	for _, bad := range []string{"10.0.0.2, unknown", "10.0.0.2–10.0.0.5, 10.0.0.5", "10.0.0.3–10.0.0.2", "2001:db8::1"} {
		if b := submit(bad); !strings.Contains(b, "Capacity unavailable") || !strings.Contains(b, "1 dynamic address<") {
			t.Fatal("bad LAN pool affected DMZ or showed partial capacity", bad)
		}
	}
}

func TestGatewayStaticNextHop(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count, reads := 1, 0
	state := "ready"
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, _ url.Values) (backend.Document, error) {
		reads++
		if resource != "interfaces" {
			t.Fatal(resource)
		}
		return backend.Document{
			Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.1", AsOf: at},
			Section:     &backend.Section{State: state, Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
			Page:        &backend.Page{Limit: 500, Total: &count, Items: json.RawMessage(`[{"name":"em0","routing_domain":2,"addresses":[{"ip":"192.0.2.2","prefix_length":24},{"ip":"192.0.2.9","prefix_length":24}]}]`)},
		}, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"inventory"}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "off")
	v.Set("wan_mode", "static")
	v.Set("wan_addr", "192.0.2.2/24")
	v.Set("next_hop", "192.0.2.9")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	const link = `href="#field-next_hop"`
	body := submit()
	for _, want := range []string{link, "192.0.2.9 on em0", "routing domain 2", "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	state = "stale"
	if strings.Contains(submit(), link) {
		t.Fatal("stale inventory")
	}
	state = "ready"
	count = 2
	if strings.Contains(submit(), link) {
		t.Fatal("partial inventory")
	}
	count = 1
	v.Set("next_hop", "192.0.2.1")
	if strings.Contains(submit(), link) {
		t.Fatal("neighbor on same subnet")
	}
	v.Set("wan_mode", "dhcp")
	v.Set("next_hop", "")
	if strings.Contains(submit(), link) {
		t.Fatal("DHCP uplink")
	}
	v.Set("wan_mode", "static")
	v.Set("next_hop", "192.0.2.9")
	v.Set("action", "download")
	var d backend.Draft
	if json.Unmarshal([]byte(submit()), &d) != nil || d["next_hop"] != "192.0.2.9" || len(d) != len(start.Draft) || reads != 5 {
		t.Fatal("changed download or extra reads")
	}
}

func TestGatewayDefaultRoutes(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count, reads := 3, 0
	doc := backend.Document{
		Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.2", AsOf: at},
		IPv4:        &backend.Section{State: "ready", Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
		Page: &backend.Page{Limit: 500, Total: &count, Items: json.RawMessage(`[
 {"family":4,"destination":"0.0.0.0/0","interface":"em0","gateway":"192.0.2.1"},
 {"family":4,"destination":"0.0.0.0/0","interface":"em3","gateway":"198.51.100.1"},
 {"family":4,"destination":"0.0.0.0/0","interface":"tun0","gateway":"link#8"}]`)},
	}
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, _ url.Values) (backend.Document, error) {
		reads++
		if resource != "routes" {
			t.Fatal(resource)
		}
		return doc, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"action": {"routes"}, "csrf": {csrf}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "off")
	v.Set("wan_mode", "static")
	v.Set("wan_addr", "192.0.2.2/24")
	v.Set("next_hop", "192.0.2.1")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost draft", w.Code)
		}
		return w.Body.String()
	}
	body := submit()
	for _, want := range []string{"192.0.2.1 on em0", "198.51.100.1 on em3", "Matches the proposed WAN and upstream gateway", "No IPv4 next hop to compare", "No overlaps found"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Count(body, `href="#field-next_hop"`) != 1 || strings.Count(body, `href="#field-wan"`) != 2 {
		t.Fatal("incorrect default route differences")
	}
	v.Set("wan_mode", "dhcp")
	v.Set("next_hop", "")
	v.Set("wan_addr", "")
	if body := submit(); strings.Contains(body, `href="#field-next_hop"`) || !strings.Contains(body, "Matches the proposed WAN interface") {
		t.Fatal("DHCP compared a next hop")
	}
	doc.IPv4.State = "stale"
	if strings.Contains(submit(), "IPv4 default routes") {
		t.Fatal("used stale defaults")
	}
	doc.IPv4.State = "ready"
	count = 0
	doc.Page.Items = json.RawMessage("[]")
	if !strings.Contains(submit(), "No IPv4 default route observed") || reads != 4 {
		t.Fatal("empty table or extra read")
	}
}

func TestMappedRouteRequiresLoopbackReject(t *testing.T) {
	row := backend.Route{Family: 6, Destination: "::ffff:0.0.0.0/96", Interface: "lo0", Gateway: "::1", Flags: "UGR", Priority: 8}
	if prefixes, ok := routePrefixes([]backend.Route{row}, 6, 1); !ok || len(prefixes) != 0 {
		t.Fatal("loopback reject must count without forwarding")
	}
	if _, ok := routePrefixes([]backend.Route{row}, 6, 0); ok {
		t.Fatal("ignored count mismatch")
	}
	for _, change := range []func(*backend.Route){
		func(r *backend.Route) { r.Flags = "UG" },
		func(r *backend.Route) { r.Interface = "em0" },
		func(r *backend.Route) { r.Gateway = "2001:db8::1" },
		func(r *backend.Route) { r.Destination = "::ffff:192.0.2.0/120" },
		func(r *backend.Route) { r.DestinationZone = "lo0" },
		func(r *backend.Route) { r.Priority = 1 },
	} {
		other := row
		change(&other)
		if _, ok := routePrefixes([]backend.Route{other}, 6, 1); ok {
			t.Fatal("accepted unsupported mapped route", other)
		}
	}
}

func TestGatewayDMZTransition(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dmz_mode"], d["tag"], d["dmz"] = "em1", "tagged", "20", "em2"
	for _, tc := range []struct{ mode, key, value, want string }{
		{"tagged", "tag", "30", "DMZ tag 30 on em1"},
		{"tagged", "lan", "em3", "DMZ tag 20 on em3"},
		{"tagged", "dmz_mode", "physical", "Connect DMZ hosts through em2"},
		{"physical", "dmz", "em4", "Connect DMZ hosts through em4"},
		{"physical", "dmz_mode", "off", "Plan where to move DMZ hosts"},
		{"physical", "tag", "30", ""},
		{"tagged", "dmz", "em4", ""},
		{"off", "dmz", "em4", ""},
		{"tagged", "lease", "6", ""},
		{"tagged", "lan", "em0", ""},
	} {
		d["dmz_mode"] = tc.mode
		raw, _ := json.Marshal(d)
		v := url.Values{"csrf": {csrf}, "action": {"review"}, "original": {string(raw)}}
		for k, value := range d {
			v.Set(k, value)
		}
		v.Set(tc.key, tc.value)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, "Plan the DMZ connection") != (tc.want != "") || !strings.Contains(body, tc.want) {
			t.Errorf("unexpected DMZ plan for %+v", tc)
		}
	}
}

func TestGatewayDHCPReuse(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &poolReviewReader{draftReader: &draftReader{reader: h.backend}, pool: "192.168.50.100–192.168.50.105, 192.168.50.110"}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dmz_mode"] = "em1", "physical"
	v := url.Values{"action": {"review"}, "csrf": {csrf}}
	for k, value := range d {
		v.Set(k, value)
	}
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost reviewed draft")
		}
		return w.Body.String()
	}
	const title = "Check DHCP address reuse"
	if strings.Contains(submit(), title) {
		t.Fatal("warning without original")
	}
	d["lan_fixed"] = "192.168.50.100=02:00:00:00:00:10, 192.168.50.106, 192.168.50.110"
	d["dmz_fixed"] = "192.168.60.7"
	baseline := func() { raw, _ := json.Marshal(d); v.Set("original", string(raw)) }
	baseline()
	body := submit()
	for _, want := range []string{title, "LAN · 192.168.50.100", "LAN · 192.168.50.110", "DMZ · 192.168.60.7", `href="#field-lan_fixed"`} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(body, "LAN · 192.168.50.106") {
		t.Fatal("matched gap")
	}
	d["dmz_mode"] = "off"
	baseline()
	f.pool = "192.168.50.100, bad"
	body = submit()
	if strings.Contains(body, title) || !strings.Contains(body, "Cannot check LAN address reuse") {
		t.Fatal("inactive DMZ or malformed pool")
	}
}

func TestGatewayReservationDeviceChange(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &poolReviewReader{draftReader: &draftReader{reader: h.backend}, pool: "192.168.50.100–192.168.50.105"}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dmz_mode"] = "em1", "physical"
	v := url.Values{"action": {"review"}, "csrf": {csrf}}
	for k, value := range d {
		v.Set(k, value)
	}
	const address = "192.168.50.110"
	const old = address + "=02:00:00:00:00:10"
	v.Set("lan_fixed", address+"=02:00:00:00:00:ab")
	submit := func(list string) string {
		t.Helper()
		d["lan_fixed"] = list
		raw, _ := json.Marshal(d)
		v.Set("original", string(raw))
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost reviewed draft")
		}
		return w.Body.String()
	}
	const title = "Check reservation device changes"
	body := submit(old)
	for _, want := range []string{title, "LAN · " + address, "From <code>02:00:00:00:00:10</code> to <code>02:00:00:00:00:ab</code>", `href="#field-lan_fixed"`} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	d["dmz_mode"] = "off"
	d["dmz_fixed"] = "192.168.60.9=02:00:00:00:00:20"
	v.Set("dmz_fixed", "192.168.60.9=02:00:00:00:00:21")
	for _, list := range []string{address, old + ", " + address, address + "=invalid", address + "=00:00:00:00:00:00", address + "=01:00:00:00:00:10", address + "=02-00-00-00-00-AB", v.Get("lan_fixed"), ""} {
		if strings.Contains(submit(list), title) {
			t.Fatal("unexpected device change", list)
		}
	}
	v.Set("action", "restore:lan_fixed")
	if strings.Contains(submit(old), title) {
		t.Fatal("restored reservation still flagged")
	}
}

func TestGatewayDNSChanges(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dns"], d["forwarders"] = "em1", "forward", "192.168.50.9, 192.168.50.10"
	submit := func(mode, servers string) string {
		t.Helper()
		raw, _ := json.Marshal(d)
		v := url.Values{"action": {"review"}, "csrf": {csrf}, "original": {string(raw)}}
		for k, val := range d {
			v.Set(k, val)
		}
		v.Set("dns", mode)
		v.Set("forwarders", servers)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	const title = "Review DNS forwarding changes"
	body := submit("forward", "192.168.50.10,192.168.50.11")
	for _, want := range []string{title, "Add forwarder 192.168.50.11", "Remove forwarder 192.168.50.9", `href="#field-forwarders"`, "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(body, "forwarder 192.168.50.10") || strings.Contains(submit("forward", "192.168.50.10,192.168.50.9"), title) {
		t.Fatal("unchanged server flagged")
	}
	if body := submit("local", ""); !strings.Contains(body, "Check any filtering or private DNS") || !strings.Contains(body, "Remove forwarder 192.168.50.10") {
		t.Fatal("lost external dependency")
	}
	d["forwarders"] = "bad"
	if body := submit("forward", "192.168.50.9"); !strings.Contains(body, "Cannot compare DNS forwarders") || strings.Contains(body, "Add forwarder") {
		t.Fatal("invented baseline")
	}
	d["dns"], d["forwarders"] = "local", ""
	if !strings.Contains(submit("forward", "192.168.50.9"), "Add forwarder 192.168.50.9") {
		t.Fatal("forwarding enabled")
	}
	d["lan"] = "em0"
	if strings.Contains(submit("forward", "192.168.50.9"), title) {
		t.Fatal("invalid draft")
	}
}

func TestGatewayDelegationChange(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := delegatedReader{&draftReader{reader: h.backend}}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dmz_mode"] = "em1", "physical"
	const next = "2001:db8:10::/56"
	submit := func(before, after, action string) string {
		t.Helper()
		d["delegation"] = before
		raw, _ := json.Marshal(d)
		v := url.Values{"csrf": {csrf}, "action": {action}, "original": {string(raw)}}
		for k, val := range d {
			v.Set(k, val)
		}
		v.Set("delegation", after)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	const title = "Plan IPv6 delegation changes"
	body := submit("2001:db8:20::/56", next, "review")
	for _, want := range []string{title, `href="#field-delegation"`, "LAN · 2001:db8:10::/64", "DMZ · 2001:db8:10:1::/64", "2001:db8:10:1::1", "old prefix", "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if b := submit("", next, "review"); !strings.Contains(b, "Confirm the ISP") || strings.Contains(b, "old prefix") {
		t.Fatal("new delegation")
	}
	if b := submit(next, "", "review"); !strings.Contains(b, "withdraws downstream router advertisements") || strings.Contains(b, "Confirm the ISP") {
		t.Fatal("removed delegation")
	}
	if b := submit("invalid", next, "review"); !strings.Contains(b, "Cannot compare the opened IPv6 delegation") || strings.Contains(b, "old prefix") {
		t.Fatal("unknown delegation")
	}
	if strings.Contains(submit("2001:0db8:0010::/56", next, "review"), title) || strings.Contains(submit(next, "", "restore:delegation"), title) {
		t.Fatal("unchanged delegation")
	}
	d["lan"] = "em0"
	if strings.Contains(submit("", next, "review"), title) {
		t.Fatal("invalid draft")
	}
}

func TestGatewayReplacementScope(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["lan_addr"], d["lease"] = "em1", "192.168.50.1/24", "12"
	d["wan_mode"], d["next_hop"] = "static", "192.0.2.1"
	raw, _ := json.Marshal(d)
	v := url.Values{"csrf": {csrf}, "action": {"review"}, "original": {string(raw)}}
	for k, val := range d {
		v.Set(k, val)
	}
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost download")
		}
		return w.Body.String()
	}
	const title = "Offline replacement scope"
	const services = "Only DHCP and DNS fields changed"
	const outside = "Outside both replacement commands"
	if strings.Contains(submit(), title) {
		t.Fatal("no edits")
	}
	v.Set("lease", "24")
	v.Set("dns", "forward")
	v.Set("forwarders", "192.0.2.8")
	if body := submit(); !strings.Contains(body, title) || !strings.Contains(body, services) {
		t.Fatal("service edits")
	}
	v.Set("lan_addr", "192.168.50.2/24")
	v.Set("next_hop", "192.0.2.3")
	staticReview := submit()
	for _, want := range []string{"draft gateway-static", "openbsd-8.0-managed-static-v1", "LAN gateway", "Upstream gateway"} {
		if !strings.Contains(staticReview, want) || strings.Contains(staticReview, services) || strings.Contains(staticReview, outside) {
			t.Fatal("static edits", want)
		}
	}
	for _, value := range []string{"192.168.50.2/25", "192.168.51.2/24"} {
		v.Set("lan_addr", value)
		if body := submit(); !strings.Contains(body, outside) || !strings.Contains(body, `href="#field-lan_addr"`) {
			t.Fatal("subnet change", value)
		}
	}
	v.Set("lan_addr", d["lan_addr"])
	v.Set("next_hop", d["next_hop"])
	v.Set("lan", "em3")
	if body := submit(); !strings.Contains(body, outside) || !strings.Contains(body, `href="#field-lan"`) {
		t.Fatal("port change")
	}
	v.Set("action", "restore:lan")
	if body := submit(); !strings.Contains(body, services) || strings.Contains(body, outside) {
		t.Fatal("stale scope after restore")
	}
}

func TestGatewayServicePreview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["lan_addr"], d["lease"] = "em1", "192.168.50.1/24", "12"
	d["dns"], d["dmz_mode"] = "local", "physical"
	raw, _ := json.Marshal(d)
	v := url.Values{"csrf": {csrf}, "action": {"review"}, "original": {string(raw)}}
	for k, val := range d {
		v.Set(k, val)
	}
	submit := func(code int) string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != code || w.Header().Get("Content-Disposition") != "" {
			t.Fatal("unexpected response", w.Code)
		}
		return w.Body.String()
	}
	const button = `value="preview-services"`
	v.Set("lan", "em3")
	v.Set("lan_addr", "192.168.50.2/24")
	if strings.Contains(submit(200), button) {
		t.Fatal("no service edits")
	}
	services := map[string]string{"lease": "24", "lan_pool": "192.168.50.90-192.168.50.99", "lan_fixed": "192.168.50.20", "dmz_pool": "192.168.60.80-192.168.60.90", "dmz_fixed": "192.168.60.9", "dns": "forward", "forwarders": "192.0.2.8"}
	for k, val := range services {
		v.Set(k, val)
	}
	if body := submit(200); !strings.Contains(body, button) || !strings.Contains(body, `formtarget="_blank"`) || !strings.Contains(body, `rel="noopener"`) {
		t.Fatal("missing separate preview")
	}
	v.Set("action", "preview-services")
	body := submit(200)
	for _, want := range []string{"Service preview", `name="lan" value="em1"`, `name="lan_addr" value="192.168.50.1/24"`, "Download reviewed JSON", "Only DHCP and DNS fields changed"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	for k, val := range services {
		if !strings.Contains(body, `name="`+k+`" value="`+val+`"`) {
			t.Fatal("lost", k)
		}
	}
	if strings.Contains(body, button) || strings.Contains(body, "em3") {
		t.Fatal("kept network change")
	}
	d["lan"] = "em0"
	invalid, _ := json.Marshal(d)
	v.Set("original", string(invalid))
	if body := submit(200); strings.Contains(body, "Download reviewed JSON") || !strings.Contains(body, "Choose another interface") {
		t.Fatal("skipped Core validation")
	}
	calls := f.calls
	v.Del("original")
	submit(400)
	v.Set("original", string(raw))
	v.Set("entry_change", "add_lan")
	v.Set("entry_ip", "192.168.50.5")
	v.Set("entry_mac", "")
	submit(400)
	if f.calls != calls {
		t.Fatal("invalid preview reached Core")
	}
}

func TestGatewayStaticPreview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["lan_addr"], d["lease"] = "em1", "192.168.50.1/24", "12"
	d["dmz_mode"], d["dmz"], d["dmz_addr"] = "physical", "em2", "192.168.60.1/24"
	d["wan_mode"], d["wan_addr"], d["next_hop"] = "static", "192.0.2.2/24", "192.0.2.1"
	d["delegation"] = "2001:db8:10::/56"
	v := url.Values{"csrf": {csrf}, "action": {"review"}}
	for k, val := range d {
		v.Set(k, val)
	}
	baseline := func() { raw, _ := json.Marshal(d); v.Set("original", string(raw)) }
	baseline()
	submit := func(code int) string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != code || w.Header().Get("Content-Disposition") != "" {
			t.Fatal("unexpected response", w.Code)
		}
		return w.Body.String()
	}
	const button = `value="preview-static"`
	v.Set("lan_addr", "192.168.50.2/24")
	v.Set("next_hop", "192.0.2.3")
	v.Set("lease", "24")
	if strings.Contains(submit(200), button) {
		t.Fatal("no unrelated changes")
	}
	v.Set("lan", "em3")
	v.Set("dmz_addr", "192.168.61.1/24")
	if !strings.Contains(submit(200), button) {
		t.Fatal("missing static preview")
	}
	v.Set("action", "preview-static")
	body := submit(200)
	for _, want := range []string{"Managed static preview", "openbsd-8.0-managed-static-v1", `name="lan" value="em1"`, `name="lan_addr" value="192.168.50.2/24"`, `name="dmz_addr" value="192.168.60.1/24"`, `name="next_hop" value="192.0.2.3"`, `name="lease" value="24"`, "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(body, button) || strings.Contains(body, "Outside both replacement commands") {
		t.Fatal("retained incompatible edits")
	}
	d["lan"] = "em0"
	baseline()
	if strings.Contains(submit(200), "Download reviewed JSON") {
		t.Fatal("invalid preview")
	}
	d["lan"] = "em1"
	calls := f.calls
	v.Del("original")
	submit(400)
	v.Set("entry_change", "add_lan")
	v.Set("entry_ip", "192.168.50.5")
	v.Set("entry_mac", "")
	baseline()
	submit(400)
	v.Del("entry_change")
	v.Del("entry_ip")
	v.Del("entry_mac")
	d["wan_mode"] = "dhcp"
	baseline()
	submit(400)
	if f.calls != calls {
		t.Fatal("invalid request reached Core")
	}
	v.Set("action", "review")
	if strings.Contains(submit(200), button) {
		t.Fatal("DHCP baseline")
	}
}

func TestGatewayDHCPWANOverlaps(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count := 2
	state := "ready"
	rows := json.RawMessage(`[{"name":"em0","routing_domain":4,"addresses":[{"ip":"10.2.3.4","prefix_length":24},{"ip":"172.16.1.2","prefix_length":16},{"ip":"2001:db8::1","prefix_length":64}]},{"name":"em1","addresses":[{"ip":"10.8.1.2","prefix_length":16}]}]`)
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, _ url.Values) (backend.Document, error) {
		if resource != "interfaces" {
			t.Fatal(resource)
		}
		return backend.Document{
			Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.1", AsOf: at},
			Section:     &backend.Section{State: state, Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
			Page:        &backend.Page{Limit: 500, Total: &count, Items: rows},
		}, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"inventory"}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("wan_mode", "dhcp")
	v.Set("dmz_mode", "off")
	v.Set("routes", "10.2.0.0/16, 10.8.0.0/16, 2001:db8::/48")
	v.Set("vpn", "172.16.1.0/24")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost draft")
		}
		return w.Body.String()
	}
	const title = "Possible DHCP WAN overlap"
	body := submit()
	for _, want := range []string{title, `href="#field-routes">Route · 10.2.0.0/16`, `href="#field-vpn">VPN · 172.16.1.0/24`, "10.2.3.0/24 on em0 (routing domain 4)", "172.16.0.0/16 on em0", `name="wan_addr" value=""`} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	for _, bad := range []string{"10.2.3.4", "Route · 10.8.", "Route · 2001:"} {
		if strings.Contains(body, bad) {
			t.Fatal("unexpected", bad)
		}
	}
	state = "stale"
	if strings.Contains(submit(), title) {
		t.Fatal("stale inventory")
	}
	state = "ready"
	v.Set("wan_addr", "192.0.2.2/24")
	if strings.Contains(submit(), title) {
		t.Fatal("supplied WAN")
	}
	v.Set("wan_addr", "")
	rows = json.RawMessage(strings.Replace(string(rows), "172.16.1.2", "bad", 1))
	if strings.Contains(submit(), title) {
		t.Fatal("incomplete inventory")
	}
}

func TestGatewayForwarderRoutes(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	count := 4
	doc := backend.Document{
		Observation: &backend.Metadata{Generation: "01000000000000000000000000000000.1", AsOf: at},
		IPv4:        &backend.Section{State: "ready", Latest: "ready", FactsStarted: &at, FactsCompleted: &at, Count: &count},
		Page: &backend.Page{Limit: 500, Total: &count, Items: json.RawMessage(`[
 {"family":4,"destination":"192.0.2.9/32","interface":"wg0","flags":"UG"},
 {"family":4,"destination":"192.0.2.0/24","interface":"em2"},
 {"family":4,"destination":"0.0.0.0/0","interface":"em0"},
 {"family":4,"destination":"192.0.2.9/32","interface":"lo0","flags":"UGR","priority":8}]`)},
	}
	calls := 0
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, _ url.Values) (backend.Document, error) {
		if resource != "routes" {
			t.Fatal(resource)
		}
		calls++
		return doc, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"action": {"routes"}, "csrf": {csrf}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("lan_addr", "192.168.50.1/24")
	v.Set("dmz_mode", "off")
	v.Set("dns", "forward")
	v.Set("forwarders", "192.0.2.9, 198.51.100.8")
	submit := func() string {
		t.Helper()
		before := calls
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || calls != before+1 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("unexpected route review")
		}
		return w.Body.String()
	}
	const heading = "DNS forwarder route matches"
	body := submit()
	for _, want := range []string{heading, `href="#field-forwarders">192.0.2.9`, "192.0.2.9/32 on wg0", "192.0.2.9/32 on lo0", "UGR", "Priority 8", "198.51.100.8", "Default route only", "0.0.0.0/0 on em0"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(body, "192.0.2.0/24 on em2") {
		t.Fatal("less specific match")
	}
	count = 0
	doc.Page.Items = json.RawMessage("[]")
	if strings.Count(submit(), "No matching IPv4 route observed") != 2 {
		t.Fatal("missing route")
	}
	doc.IPv4.State = "stale"
	if strings.Contains(submit(), heading) {
		t.Fatal("stale")
	}
	doc.IPv4.State = "ready"
	doc.Observation.RoutingTable = 1
	if strings.Contains(submit(), heading) {
		t.Fatal("wrong table")
	}
	doc.Observation.RoutingTable = 0
	count = 1
	if strings.Contains(submit(), heading) {
		t.Fatal("partial")
	}
	count = 0
	v.Set("dns", "local")
	v.Set("forwarders", "")
	if strings.Contains(submit(), heading) {
		t.Fatal("local DNS")
	}
}

func TestGatewayNetworkEntries(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["lease"] = "em1", "24"
	d["routes"], d["vpn"] = "10.0.0.0/8", "2001:db8:1::/48, 172.20.0.0/16"
	v := url.Values{"csrf": {csrf}, "action": {"review"}, "entry_change": {""}, "entry_ip": {""}, "entry_mac": {""}}
	for k, val := range d {
		v.Set(k, val)
	}
	submit := func(change, prefix string, code int) string {
		t.Helper()
		v.Set("network_change", change)
		v.Set("network_prefix", prefix)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != code {
			t.Fatalf("%s %s got %d want %d", change, prefix, w.Code, code)
		}
		return w.Body.String()
	}
	body := submit("add_routes", "192.0.2.0/24", 200)
	for _, want := range []string{`name="routes" value="10.0.0.0/8, 192.0.2.0/24"`, `name="lease" value="24"`, d["vpn"], "Download reviewed JSON", `name="network_prefix"`} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if !strings.Contains(submit("remove_vpn", "2001:0db8:1::/48", 200), `name="vpn" value="172.20.0.0/16"`) {
		t.Fatal("IPv6 removal")
	}
	if b := submit("add_vpn", "2001:0db8:2::/48", 200); !strings.Contains(b, "172.20.0.0/16, 2001:db8:2::/48") {
		t.Fatal("canonical IPv6 addition")
	}
	if b := submit("remove_routes", "10.0.0.0/8", 200); !strings.Contains(b, `name="routes" value=""`) {
		t.Fatal("last route removal")
	}
	calls := f.calls
	long := strings.Repeat("10.0.0.0/8, ", 42) + "::/8"
	v.Set("routes", long)
	if b := submit("add_routes", "192.0.2.0/24", 400); !strings.Contains(b, long) || !strings.Contains(b, "512-character limit") {
		t.Fatal("oversized list changed")
	}
	v.Set("routes", d["routes"])
	for _, tc := range [][2]string{{"add_routes", "10.0.0.0/8"}, {"add_vpn", "2001:0db8:1::/48"}, {"remove_routes", "192.0.2.0/24"}, {"add_routes", "192.0.2.4/24"}, {"add_routes", "0.0.0.0/0"}, {"add_lan", "192.0.2.0/24"}, {"add_vpn", "::/0"}, {"add_vpn", "::ffff:10.0.0.0/104"}} {
		if b := submit(tc[0], tc[1], 400); !strings.Contains(b, tc[1]) || strings.Contains(b, "Download reviewed JSON") {
			t.Fatal("lost failed edit", tc)
		}
	}
	v.Set("vpn", d["vpn"]+", 2001:0db8:1::/48")
	submit("remove_vpn", "2001:db8:1::/48", 400)
	v.Set("vpn", d["vpn"])
	v.Set("entry_change", "add_lan")
	v.Set("entry_ip", "192.168.50.5")
	if b := submit("add_routes", "192.0.2.0/24", 400); !strings.Contains(b, "192.168.50.5") || !strings.Contains(b, "192.0.2.0/24") || !strings.Contains(b, `name="routes" value="10.0.0.0/8"`) {
		t.Fatal("lost concurrent edits")
	}
	v.Set("entry_change", "")
	v.Set("entry_ip", "")
	raw, _ := json.Marshal(d)
	v.Set("original", string(raw))
	v.Set("action", "restore:lease")
	submit("add_routes", "192.0.2.0/24", 400)
	v.Set("action", "download")
	submit("add_routes", "192.0.2.0/24", 400)
	if f.calls != calls {
		t.Fatal("invalid operation reached Core")
	}
	for _, key := range []string{"entry_change", "entry_ip", "entry_mac", "network_change", "network_prefix"} {
		v.Del(key)
	}
	v.Set("routes", "10.0.0.0/8, 192.0.2.0/24")
	w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
	var saved backend.Draft
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &saved) != nil || len(saved) != len(d) || saved["routes"] != v.Get("routes") || saved["vpn"] != d["vpn"] {
		t.Fatal("unexpected saved draft")
	}
}

func TestGatewayRouteVPNOverlap(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, _ url.Values) (backend.Document, error) {
		t.Fatal("unexpected observation", resource)
		return backend.Document{}, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"review"}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("routes", "10.0.0.0/8, 2001:db8:20:1::/64, 172.16.0.0/12, 172.16.0.0/16")
	v.Set("vpn", "10.1.0.0/16, 2001:0db8:20::/48, 172.16.0.0/16, 2001:db8:20::/48")
	submit := func() string {
		t.Helper()
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	const title = "Routed and VPN networks overlap"
	body := submit()
	for _, want := range []string{title, `href="#field-routes">10.0.0.0/8`, `href="#field-vpn">10.1.0.0/16`, `href="#field-routes">2001:db8:20:1::/64`, `href="#field-routes">172.16.0.0/16`, "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Count(body, `href="#field-vpn">2001:db8:20::/48`) != 1 || strings.Contains(body, `href="#field-routes">172.16.0.0/12`) {
		t.Fatal("duplicate or weaker example")
	}
	v.Set("lan", "em0")
	if strings.Contains(submit(), title) {
		t.Fatal("invalid proposal")
	}
	v.Set("lan", "em1")
	v.Set("routes", "10.0.0.0/8")
	v.Set("vpn", "10.1.0.0/16, 11.0.0.0/8, 2001:db8::/32")
	v.Set("network_change", "remove_vpn")
	v.Set("network_prefix", "10.1.0.0/16")
	if b := submit(); strings.Contains(b, title) || !strings.Contains(b, "Download reviewed JSON") {
		t.Fatal("stale warning after removing overlap")
	}
}

func TestGatewayWANScope(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: readerFunc(func(_ context.Context, resource string, _ url.Values) (backend.Document, error) {
		t.Fatal("unexpected observation", resource)
		return backend.Document{}, nil
	})}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	v := url.Values{"csrf": {csrf}, "action": {"review"}}
	for k, val := range start.Draft {
		v.Set(k, val)
	}
	v.Set("lan", "em1")
	v.Set("wan_mode", "dhcp")
	submit := func(prefix string) string {
		t.Helper()
		v.Set("wan_addr", prefix)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	const private = "Private WAN address"
	const shared = "Shared WAN address"
	for _, prefix := range []string{"10.1.2.3/8", "172.16.0.2/24", "172.31.255.2/24", "192.168.1.10/24"} {
		body := submit(prefix)
		for _, want := range []string{private, "double NAT", "Verify the DHCP lease", `href="#field-wan_addr"`, "Download reviewed JSON"} {
			if !strings.Contains(body, want) || strings.Contains(body, shared) {
				t.Fatal(prefix, want)
			}
		}
	}
	for _, prefix := range []string{"100.64.0.1/10", "100.127.255.254/10"} {
		if body := submit(prefix); !strings.Contains(body, shared) || !strings.Contains(body, "provider") || strings.Contains(body, private) {
			t.Fatal(prefix)
		}
	}
	for _, prefix := range []string{"", "100.63.255.1/24", "100.128.0.1/24", "172.15.0.1/24", "172.32.0.1/24", "192.0.2.2/24"} {
		if body := submit(prefix); strings.Contains(body, private) || strings.Contains(body, shared) {
			t.Fatal(prefix)
		}
	}
	v.Set("wan_mode", "static")
	v.Set("next_hop", "192.168.1.1")
	if b := submit("192.168.1.2/24"); !strings.Contains(b, private) || strings.Contains(b, "Verify the DHCP lease") {
		t.Fatal("static uplink")
	}
	if strings.Contains(submit("192.169.1.2/15"), private) {
		t.Fatal("classified the subnet or next hop")
	}
	v.Set("lan", "em0")
	if strings.Contains(submit("192.168.1.2/24"), private) {
		t.Fatal("invalid draft")
	}
}

func TestGatewayDMZAccessReview(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dmz_mode"], d["dmz"] = "em1", "off", "em2"
	d["lan_dmz"], d["dmz_web"] = "allow", "web"
	submit := func(mode, lan, web, action string) string {
		t.Helper()
		raw, _ := json.Marshal(d)
		v := url.Values{"csrf": {csrf}, "action": {action}, "original": {string(raw)}}
		for k, val := range d {
			v.Set(k, val)
		}
		v.Set("dmz_mode", mode)
		v.Set("lan_dmz", lan)
		v.Set("dmz_web", web)
		v.Set("dmz", "em3")
		if mode == "tagged" {
			v.Set("tag", "20")
		}
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	const title = "Review DMZ access changes"
	const fromLAN = `href="#field-lan_dmz"`
	const toWeb = `href="#field-dmz_web"`
	body := submit("physical", "allow", "web", "review")
	for _, want := range []string{title, fromLAN, toWeb, "LAN clients can initiate", "public destinations on TCP ports 80 and 443", "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(submit("off", "deny", "deny", "review"), title) {
		t.Fatal("inactive DMZ")
	}
	d["dmz_mode"] = "physical"
	if strings.Contains(submit("physical", "allow", "web", "review"), title) {
		t.Fatal("port only")
	}
	if b := submit("physical", "deny", "web", "review"); !strings.Contains(b, "Block new connections from LAN") || strings.Contains(b, toWeb) {
		t.Fatal("LAN restriction")
	}
	if b := submit("physical", "allow", "deny", "review"); !strings.Contains(b, "Block new connections from the DMZ to the Internet") || strings.Contains(b, fromLAN) {
		t.Fatal("web restriction")
	}
	if strings.Contains(submit("physical", "allow", "deny", "restore:dmz_web"), title) {
		t.Fatal("stale access change")
	}
	d["lan_dmz"], d["dmz_web"] = "deny", "deny"
	if b := submit("tagged", "allow", "web", "review"); !strings.Contains(b, fromLAN) || !strings.Contains(b, toWeb) {
		t.Fatal("tagged DMZ")
	}
	d["lan"] = "em0"
	if strings.Contains(submit("physical", "allow", "web", "review"), title) {
		t.Fatal("invalid draft")
	}
}

func TestGatewayReservationMoves(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dmz_mode"], d["dmz"] = "em1", "physical", "em2"
	const old = "192.168.50.10=02-00-00-00-00-AB"
	const moved = "192.168.50.11=02:00:00:00:00:ab"
	const dmz = "192.168.60.20=02:00:00:00:00:ab"
	d["lan_fixed"] = old
	submit := func(mode, lanFixed, dmzFixed string) string {
		t.Helper()
		raw, _ := json.Marshal(d)
		v := url.Values{"csrf": {csrf}, "action": {"review"}, "original": {string(raw)}}
		for k, val := range d {
			v.Set(k, val)
		}
		v.Set("dmz_mode", mode)
		if mode == "tagged" {
			v.Set("tag", "20")
		}
		v.Set("lan_fixed", lanFixed)
		v.Set("dmz_fixed", dmzFixed)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	const title = "Review DHCP reservation moves"
	body := submit("physical", moved, "")
	for _, want := range []string{title, "From LAN 192.168.50.10", `href="#field-lan_fixed">LAN 192.168.50.11`, "Download reviewed JSON"} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(body, "Check zone access") {
		t.Fatal("unchanged zone")
	}
	if b := submit("tagged", "", dmz); !strings.Contains(b, `href="#field-dmz_fixed">DMZ 192.168.60.20`) || !strings.Contains(b, "Check zone access") {
		t.Fatal("zone change")
	}
	for _, before := range []string{old + ", " + moved, old + ", 192.168.50.10", "192.168.50.10", "192.168.50.10=invalid", "192.168.50.11=02-00-00-00-00-AB"} {
		d["lan_fixed"] = before
		if strings.Contains(submit("physical", moved, ""), title) {
			t.Fatal("unexpected move", before)
		}
	}
	d["lan_fixed"], d["dmz_fixed"] = old, dmz
	if strings.Contains(submit("physical", moved, ""), title) {
		t.Fatal("ambiguous MAC across zones")
	}
	d["lan_fixed"] = ""
	if !strings.Contains(submit("off", moved, ""), "From DMZ 192.168.60.20") {
		t.Fatal("lost opened DMZ")
	}
	d["dmz_mode"] = "off"
	if strings.Contains(submit("physical", moved, ""), title) {
		t.Fatal("inactive original")
	}
	d["lan_fixed"] = old
	if strings.Contains(submit("off", "", dmz), title) {
		t.Fatal("inactive proposal")
	}
	d["lan"] = "em0"
	if strings.Contains(submit("off", moved, ""), title) {
		t.Fatal("invalid proposal")
	}
}

func TestGatewayDHCPConversions(t *testing.T) {
	h, token, _ := fixture(t)
	cookie, csrf := signIn(t, h, token)
	f := &draftReader{reader: h.backend}
	h.backend = f
	start, _ := f.Gateway(context.Background(), nil)
	d := start.Draft
	d["lan"], d["dmz_mode"], d["dmz"] = "em1", "physical", "em2"
	const lan, dmz = "192.168.50.10", "192.168.60.20"
	d["lan_fixed"], d["dmz_fixed"] = lan, dmz+"=02-00-00-00-00-AB"
	submit := func(action string) string {
		t.Helper()
		raw, _ := json.Marshal(d)
		v := url.Values{"csrf": {csrf}, "action": {action}, "original": {string(raw)}}
		for k, val := range d {
			v.Set(k, val)
		}
		v.Set("lan_fixed", lan+"=02:00:00:00:00:10")
		v.Set("dmz_mode", "physical")
		v.Set("dmz_fixed", dmz)
		w := serve(h, request(h, "POST", "/networks/setup", v.Encode(), cookie))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Download reviewed JSON") {
			t.Fatal("lost reviewed draft")
		}
		return w.Body.String()
	}
	const title = "Review DHCP exclusions and reservations"
	body := submit("review")
	for _, want := range []string{title,
		`href="#field-lan_fixed">LAN 192.168.50.10</a> · Exclusion to reservation for <code>02:00:00:00:00:10</code>`,
		`href="#field-dmz_fixed">DMZ 192.168.60.20</a> · Reservation for <code>02:00:00:00:00:ab</code> to exclusion`} {
		if !strings.Contains(body, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(body, "Check reservation device changes") || strings.Contains(body, "Check DHCP address reuse") {
		t.Fatal("conversion misclassified")
	}
	d["dmz_mode"] = "off"
	if strings.Contains(submit("restore:lan_fixed"), title) {
		t.Fatal("restored or inactive entry flagged")
	}
	for _, list := range []string{"", lan + "=", lan + "=bad", lan + ", " + lan, lan + "=02:00:00:00:00:11, " + lan} {
		d["lan_fixed"] = list
		if strings.Contains(submit("review"), title) {
			t.Fatal("unexpected conversion", list)
		}
	}
}
