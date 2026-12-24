// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

type view struct{ Title, Resource, Description string }

var views = map[string]view{
	"/system/checks":   {"Service checks", "service-checks", "Named local reports with separate collection status and freshness."},
	"/system/services": {"Process observations", "services", "Local process counts; health and enablement are unknown."},
	"/":                {"Overview", "current", "Understand the latest observed state of your gateway."},
	"/networks":        {"Networks", "interfaces", "Interfaces and addresses, exactly as observed."},
	"/networks/routes": {"Routes", "routes", "Observed routes in routing table zero."},
	"/traffic":         {"Traffic", "counters", "Observed byte totals and estimated traffic over time."},
	"/system":          {"System", "current", "Operating system and collection health."},
	"/access":          {"Access", "pf", "Observed PF status and tracked connection states."},
	"/access/rules":    {"Rule counters", "pf-rules", "Exact observed totals for labelled main-ruleset rows."},
	"/vpn":             {"VPN", "", "VPN management is planned for M4."},
}

type navItem struct {
	Path, Title string
	Active      bool
}
type viewData struct {
	Operator                                                       bool
	Change                                                         *changePage
	Gateway                                                        *gatewayPage
	TrafficPreview                                                 bool
	Title, Path, Description, CSRF, Error, ErrorCode, Notice, Next string
	Doc                                                            backend.Document
	Nav                                                            []navItem
	Selected                                                       bool
	Current, Reload                                                string
	Chart                                                          *trafficChart
}

func stringNumber(value int) string { return strconv.Itoa(value) }
func (h *handler) page(w http.ResponseWriter, r *http.Request, s session, notice string) {
	v, ok := views[r.URL.Path]
	if !ok {
		deny(w, 404)
		return
	}
	q, err := backend.Query(r.URL.RawQuery, v.Resource == "interfaces" || v.Resource == "routes" || v.Resource == "counters" || v.Resource == "pf-rules")
	if v.Resource == "services" || v.Resource == "service-checks" {
		q, err = backend.ServicesQuery(r.URL.RawQuery)
		if r.URL.ForceQuery {
			err = backend.ErrQuery
		}
	}
	var selection trafficSelection
	if r.URL.Path == "/traffic" {
		parsed, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr == nil {
			if _, present := parsed["interface"]; present {
				v.Resource = "history"
				q, selection, err = trafficQuery(r.URL.RawQuery)
			}
		}
	}
	if err != nil || v.Resource == "" && len(q) != 0 {
		deny(w, 400)
		return
	}
	d := viewData{Title: v.Title, Path: r.URL.Path, Description: v.Description, CSRF: s.csrf, Notice: notice, Selected: q.Get("generation") != "" || q.Get("cursor") != "", Current: r.URL.Path, Reload: r.URL.RequestURI()}
	if v.Resource == "history" {
		d.TrafficPreview = h.trafficPreview != nil
		d.Current += "?" + url.Values{"interface": {q.Get("interface")}}.Encode()
	}
	d.Nav = navigation(r.URL.Path)
	status := 200
	if v.Resource != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		d.Doc, err = h.backend.Read(ctx, v.Resource, q)
		if err != nil {
			status = 502
			d.Error = "Core could not provide this observation."
			d.ErrorCode = "connection_unavailable"
			var refused backend.Failure
			if errors.As(err, &refused) {
				d.ErrorCode = refused.Code
				switch refused.Code {
				case "generation_expired":
					status = 410
					d.Error = "This observation has expired. Select the current observation to continue."
				case "observation_pending":
					status = 503
					d.Error = "Waiting for Core's first completed observation."
				case "not_implemented":
					status = 200
					d.Error = "PF observations are not configured."
					d.Description = "Core has no attached PF observer. Firewall state and connection totals are unavailable."
					if v.Resource == "pf-rules" {
						d.Error = "PF rule observations are not configured."
						d.Description = "Core has no attached rule observer. Labelled rule totals are unavailable."
					}
				case "not_found":
					if v.Resource == "service-checks" && refused.Status == 404 {
						status = 200
						d.Error = "Service checks unavailable on this Core version."
					}
					if v.Resource == "services" && refused.Status == 404 {
						status = 200
						d.Error = "Process observations are unavailable on this Core version."
					}
				case "unauthorized":
					status = 503
					d.Error = "Console could not authenticate to Core. Check backend credential provisioning."
				case "interface_not_observed":
					status = 404
					d.Error = "This interface has no samples in the selected history window."
				case "invalid_query":
					status = 400
					d.Error = "Core refused this observation selection."
				}
			}
		} else {
			d.Doc.DecodeRows(v.Resource)
			if d.Doc.History != nil {
				pinned := url.Values{"interface": {q.Get("interface")}, "generation": {d.Doc.Observation.Generation}}
				d.Chart, err = selectedTrafficChart(d.Doc.History, selection, pinned)
				if err != nil {
					status = 400
					d.Error, d.ErrorCode = "This traffic window is outside the available evidence or exceeds the selection limit.", "window_unavailable"
					var refused backend.Failure
					if errors.As(err, &refused) && refused.Code == "interval_unavailable" {
						status = 404
						d.Error, d.ErrorCode = "This source interval is unavailable in the selected evidence window.", "interval_unavailable"
					}
					d.Doc = backend.Document{}
				} else {
					d.Reload = d.Chart.Reload
					if d.TrafficPreview {
						d.Chart.Data = d.Chart.plotJSON(d.Doc.Observation.Generation)
					}
				}
			}
			if p := d.Doc.Page; p != nil && p.Next != nil {
				d.Next = r.URL.Path + "?" + url.Values{"cursor": {*p.Next}}.Encode()
			}
		}
	}
	w.Header().Set("Vary", "HX-Request, HX-Target")
	name := "page"
	if fragmentRequest(r) {
		name = "workspace"
		w.Header().Set("X-Arxwall-Fragment", "workspace")
	}
	h.render(w, status, name, d)
}

func navigation(selected string) []navItem {
	switch selected {
	case "/networks/routes", "/networks/setup":
		selected = "/networks"
	case "/access/rules", "/access/changes":
		selected = "/access"
	case "/system/services", "/system/checks":
		selected = "/system"
	}
	var items []navItem
	for _, path := range []string{"/", "/networks", "/access", "/vpn", "/traffic", "/system"} {
		items = append(items, navItem{path, views[path].Title, path == selected})
	}
	return items
}
