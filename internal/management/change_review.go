// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/gonz0w/arxwall-core/internal/policy"
)

// Reproduce the complete fixed compiler frame, including its length table.
// Use the previous policy with these facts only if it reproduces the exact
// confirmed bundle. A topology change needs separate recovery planning.
func compiled(c *policy.Candidate, facts, expected []byte) (*policy.FilterPreview, error) {
	preview, e := policy.CompilePublications(c, facts)
	if e != nil {
		return nil, e
	}
	parts := [][]byte{c.Canonical(), facts, preview.PF(), preview.Canonical()}
	h := sha256.New()
	h.Write([]byte("ARXCB01\n"))
	for _, b := range parts {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b))))
	}
	for _, b := range parts {
		h.Write(b)
	}
	if !bytes.Equal(h.Sum(nil), expected) {
		return nil, ErrPlanning
	}
	return preview, nil
}

func endpoint(c *policy.Candidate) string {
	var data struct {
		Management struct {
			Address string `json:"destination_address"`
			Port    uint16 `json:"destination_port"`
		} `json:"management_path"`
	}
	if json.Unmarshal(c.Canonical(), &data) != nil {
		return ""
	}
	a, e := netip.ParseAddr(data.Management.Address)
	if e != nil || !a.IsGlobalUnicast() || a.Is4In6() || data.Management.Port == 0 {
		return ""
	}
	if data.Management.Port == 443 {
		if a.Is6() {
			return "[" + a.String() + "]"
		}
		return a.String()
	}
	return netip.AddrPortFrom(a, data.Management.Port).String()
}

// Keep one ordered replacement span, including all intermediate rules.
// Sorting or set subtraction would conceal precedence changes.
func pfDiff(old, next []byte) string {
	if bytes.Equal(old, next) {
		return "No PF text changes."
	}
	a, b := strings.Split(string(old), "\n"), strings.Split(string(next), "\n")
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		a = a[1:]
		b = b[1:]
	}
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a = a[:len(a)-1]
		b = b[:len(b)-1]
	}
	var out strings.Builder
	for _, s := range a {
		out.WriteString("- " + s + "\n")
	}
	for _, s := range b {
		out.WriteString("+ " + s + "\n")
	}
	return out.String()
}

func (c *changeRelay) review(ctx context.Context, a *changeAttempt, id []byte) (changeResult, error) {
	var empty changeResult
	r := a.result
	r.Plan = hex.EncodeToString(id)
	if a.result.Plan != "" && a.result.Plan != r.Plan {
		return empty, errConflict
	}
	_, raw, e := c.current(ctx)
	if e != nil || !readyMatches(raw, &changeAttempt{base: a.base, result: r}) {
		return empty, errConflict
	}
	req := authorityRequest()
	req[8] = 8
	copy(req[88:], id)
	view, e := c.exchange(ctx, req[:], 512+(256+256+64+2048)*1024)
	if e != nil || len(view) < 512 || string(view[:8]) != "ARXGV01\n" || planningNonzero(view[8:16]) ||
		!bytes.Equal(view[16:48], id) || !bytes.Equal(view[48:120], a.base[:]) || !bytes.Equal(view[152:216], raw[88:152]) ||
		string(bytes.TrimRight(view[216:280], "\x00")) != "openbsd-7.9-routed-static-publish-v1" ||
		string(bytes.TrimRight(view[408:472], "\x00")) != "observed-openbsd80-static-v1" || planningNonzero(view[496:512]) {
		return empty, ErrPlanning
	}
	for _, i := range []int{120, 280, 312, 344, 376} {
		if !planningNonzero(view[i : i+32]) {
			return empty, ErrPlanning
		}
	}
	var parts [4][]byte
	rest := view[512:]
	for i, maxBytes := range []int{256 << 10, 256 << 10, 64 << 10, 2 << 20} {
		n := int(binary.BigEndian.Uint32(view[480+4*i:]))
		if n < 1 || n > maxBytes || n > len(rest) {
			return empty, ErrPlanning
		}
		parts[i], rest = rest[:n], rest[n:]
	}
	if len(rest) != 0 {
		return empty, ErrPlanning
	}
	old, e := policy.ParseCandidate(parts[0])
	if e != nil || old.Revision() != r.ConfirmedRevision || !bytes.Equal(old.Canonical(), parts[0]) {
		return empty, ErrPlanning
	}
	next, e := policy.ParseCandidate(parts[1])
	if e != nil || next.Revision() != r.CandidateRevision || !bytes.Equal(next.Canonical(), parts[1]) {
		return empty, ErrPlanning
	}
	r.Endpoint = endpoint(old)
	if r.Endpoint == "" || endpoint(next) != r.Endpoint {
		return empty, errConflict
	}
	before, e := compiled(old, parts[2], view[120:152])
	if e != nil {
		return empty, ErrPlanning
	}
	after, e := compiled(next, parts[2], view[184:216])
	if e != nil || !bytes.Equal(after.Canonical(), parts[3]) {
		return empty, ErrPlanning
	}
	digest := sha256.Sum256(after.PF())
	if !bytes.Equal(digest[:], view[344:376]) {
		return empty, ErrPlanning
	}
	changes, e := policy.PreviewPolicyChange(old, next)
	if e != nil {
		return empty, ErrPlanning
	}
	r.Diff = string(changes.Export())
	r.Exposure = string(parts[3])
	r.Native = pfDiff(before.PF(), after.PF())
	r.State = "review"
	if len(r.Diff)+len(r.Exposure)+len(r.Native) > 512<<10 {
		return empty, ErrPlanning
	}
	return r, nil
}
