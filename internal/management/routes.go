// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"github.com/gonz0w/arxwall-core/internal/inventory"
	"github.com/gonz0w/arxwall-core/internal/observation"
	"net/http"
)

func (h *handler) routes(w http.ResponseWriter, v observation.View, sel selection, resource string) {
	values := []route{}
	appendFamily := func(facts *[]inventory.Route, family uint8) {
		if facts == nil {
			return
		}
		for _, r := range *facts {
			values = append(values, route{family, r.Destination, r.DestinationZone, r.Gateway, r.Flags, r.References, r.Uses, r.MTU, r.MTULocked, r.Priority, r.Interface})
		}
	}
	appendFamily(v.IPv4Routes.Facts, 4)
	appendFamily(v.IPv6Routes.Facts, 6)
	present := v.IPv4Routes.Facts != nil || v.IPv6Routes.Facts != nil
	page, err := makePage(values, present, sel, v.ID, resource)
	if err != nil {
		deny(w, 400, "invalid_query", "Page boundary refused.")
		return
	}
	send(w, 200, routesResponse{1, meta(v), sectionOf(v.IPv4Routes, count(v.IPv4Routes.Facts)),
		sectionOf(v.IPv6Routes, count(v.IPv6Routes.Facts)), v.IPv4Routes.Facts != nil && v.IPv6Routes.Facts != nil, page})
}
