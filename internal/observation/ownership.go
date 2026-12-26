// SPDX-License-Identifier: BSD-3-Clause
package observation

import "github.com/gonz0w/arxwall-core/internal/inventory"

// Recheck allocation bounds before copying a collector result into the cache.
// Parsing/semantic validation remains the native collector's responsibility.
func stringsFit(values ...string) bool {
	for _, s := range values {
		if len(s) > 256 {
			return false
		}
	}
	return true
}
func validOS(o inventory.OS) bool { return stringsFit(o.Name, o.Release, o.Architecture) }
func validInterfaces(values []inventory.Interface) bool {
	if len(values) > 128 {
		return false
	}
	addresses := 0
	for _, i := range values {
		if !stringsFit(i.Name) {
			return false
		}
		addresses += len(i.Addresses)
		if addresses > 1024 {
			return false
		}
		for _, a := range i.Addresses {
			if !stringsFit(a.IP) {
				return false
			}
		}
	}
	return true
}
func validCounters(values []inventory.Counter) bool {
	if len(values) > 128 {
		return false
	}
	for _, v := range values {
		if !stringsFit(v.Name) {
			return false
		}
	}
	return true
}
func validRoutes(values []inventory.Route) bool {
	if len(values) > 4096 {
		return false
	}
	for _, r := range values {
		if !stringsFit(r.Destination, r.DestinationZone, r.Gateway, r.Flags, r.Interface) {
			return false
		}
	}
	return true
}
func clonePointer[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
func cloneInterfaces(p *[]inventory.Interface) *[]inventory.Interface {
	if p == nil {
		return nil
	}
	values := make([]inventory.Interface, len(*p))
	copy(values, *p)
	for n := range values {
		values[n].MTU = clonePointer(values[n].MTU)
		values[n].Addresses = append([]inventory.Address{}, values[n].Addresses...)
	}
	return &values
}
func cloneCounters(p *[]inventory.Counter) *[]inventory.Counter {
	if p == nil {
		return nil
	}
	values := append([]inventory.Counter{}, (*p)...)
	return &values
}
func cloneRoutes(p *[]inventory.Route) *[]inventory.Route {
	if p == nil {
		return nil
	}
	values := append([]inventory.Route{}, (*p)...)
	for n := range values {
		values[n].MTU = clonePointer(values[n].MTU)
		values[n].MTULocked = clonePointer(values[n].MTULocked)
	}
	return &values
}
func cloneView(v View) View {
	v.OS.Facts = clonePointer(v.OS.Facts)
	v.Interfaces.Facts = cloneInterfaces(v.Interfaces.Facts)
	v.Counters.Facts = cloneCounters(v.Counters.Facts)
	v.IPv4Routes.Facts = cloneRoutes(v.IPv4Routes.Facts)
	v.IPv6Routes.Facts = cloneRoutes(v.IPv6Routes.Facts)
	if v.Services.Facts != nil {
		values := append([]inventory.Service{}, (*v.Services.Facts)...)
		v.Services.Facts = &values
	}
	v.Endpoints.Facts = clonePointer(v.Endpoints.Facts)
	v.ServiceChecks.Facts = clonePointer(v.ServiceChecks.Facts)
	v.PF.Facts = clonePointer(v.PF.Facts)
	v.PFRules.Facts = cloneRules(v.PFRules.Facts)
	return v
}
