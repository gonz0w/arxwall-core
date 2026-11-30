// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
)

const maxFilterPrefixes = 4096
const maxFilterOperations = 1 << 20

// prefixWork is shared by every prefix/table/route operation in one compilation.
type prefixWork struct {
	operations int
	err        error
}

func (w *prefixWork) step() bool {
	if w.err != nil {
		return false
	}
	if w.operations == maxFilterOperations {
		w.err = ErrBudget
		return false
	}
	w.operations++
	return true
}

func (w *prefixWork) append(out []netip.Prefix, p netip.Prefix) []netip.Prefix {
	if len(out) == maxFilterPrefixes {
		w.err = ErrBudget
		return nil
	}
	return append(out, p)
}

// flipped changes one bit of a numeric address; callers supply a valid bit index.
func flipped(a netip.Addr, bit int) netip.Addr {
	if a.Is4() {
		b := a.As4()
		b[bit/8] ^= 1 << (7 - bit%8)
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	b[bit/8] ^= 1 << (7 - bit%8)
	return netip.AddrFrom16(b)
}

func (w *prefixWork) normalize(in []netip.Prefix) []netip.Prefix {
	if w.err != nil {
		return nil
	}
	if len(in) > maxFilterPrefixes {
		w.err = ErrBudget
		return nil
	}
	ps := slices.Clone(in)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if !w.step() {
			return 0
		}
		if a.Bits() != b.Bits() {
			return a.Bits() - b.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	if w.err != nil {
		return nil
	}
	minimal := []netip.Prefix{}
	for _, p := range ps {
		contained := false
		for _, q := range minimal {
			if !w.step() {
				return nil
			}
			if q.Contains(p.Addr()) && q.Bits() <= p.Bits() {
				contained = true
				break
			}
		}
		if !contained {
			minimal = w.append(minimal, p)
		}
	}
	// The remaining prefixes are disjoint. Carry adjacent siblings upward.
	set := map[netip.Prefix]bool{}
	order := make([]netip.Prefix, 0, len(minimal))
	for i := len(minimal) - 1; i >= 0; i-- {
		p := minimal[i]
		for p.Bits() > 0 {
			if !w.step() {
				return nil
			}
			sibling := netip.PrefixFrom(flipped(p.Addr(), p.Bits()-1), p.Bits())
			if !set[sibling] {
				break
			}
			delete(set, sibling)
			p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
		}
		set[p] = true
		order = append(order, p)
	}
	out := make([]netip.Prefix, 0, len(set))
	// Map iteration must not choose the final sort's input order: comparison
	// counts participate in the shared budget and must also be deterministic.
	for _, p := range order {
		if set[p] {
			out = append(out, p)
			delete(set, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if !w.step() {
			return 0
		}
		return compareText(a.String(), b.String())
	})
	if w.err != nil {
		return nil
	}
	return out
}

func compareText(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func (w *prefixWork) subtract(in, exclusions []netip.Prefix) []netip.Prefix {
	out := w.normalize(in)
	for _, q := range w.normalize(exclusions) {
		next := []netip.Prefix{}
		for _, p := range out {
			if !w.step() {
				return nil
			}
			if !p.Overlaps(q) {
				next = w.append(next, p)
				continue
			}
			if q.Bits() <= p.Bits() {
				continue
			}
			// q is strictly inside p. Retain the other half at each split.
			for p.Bits() < q.Bits() {
				if !w.step() {
					return nil
				}
				left := netip.PrefixFrom(p.Addr(), p.Bits()+1)
				right := netip.PrefixFrom(flipped(p.Addr(), p.Bits()), p.Bits()+1)
				if left.Contains(q.Addr()) {
					next = w.append(next, right)
					p = left
				} else {
					next = w.append(next, left)
					p = right
				}
				if w.err != nil {
					return nil
				}
			}
		}
		out = next
	}
	return w.normalize(out)
}

func prefixValues(ps []netip.Prefix) []any {
	out := make([]any, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func hostPrefix(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

func routedExclusions() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/96", "::ffff:0:0/96", "fe80::/10", "fec0::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func (w *prefixWork) contains(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if !w.step() {
			return false
		}
		if p.Contains(a) {
			return true
		}
	}
	return false
}
