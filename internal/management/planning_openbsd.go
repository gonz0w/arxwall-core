//go:build openbsd && amd64 && cgo

// SPDX-License-Identifier: BSD-3-Clause
package management

import (
	"context"
	"errors"
	"github.com/gonz0w/arxwall-core/internal/gateway"
	"io"
	"net"
	"os"
	"os/user"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/arxwall-core/internal/observation"
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

const planningDirectory = "/etc/arxwall/core"
const planningFile = "planning-principal.json"

const guardianEndpoint = "/var/run/arxwall-guardian/intent.sock"

func planningMetadata(f os.FileInfo, gid uint32, directory bool) bool {
	if f == nil {
		return false
	}
	s, ok := f.Sys().(*syscall.Stat_t)
	mode := os.FileMode(0640)
	if directory {
		mode = 0750
	}
	return ok && s.Uid == 0 && s.Gid == gid && f.IsDir() == directory &&
		(directory || f.Mode().IsRegular() && s.Nlink == 1) && f.Mode().Perm() == mode &&
		f.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}

func samePlanningSnapshot(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, other := b.Sys().(*syscall.Stat_t)
	return ok && other && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() &&
		a.ModTime().Equal(b.ModTime()) && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && x.Ctim == y.Ctim
}

func planningAncestors() bool {
	for _, path := range []string{"/", "/etc", "/etc/arxwall"} {
		f, e := os.Lstat(path)
		if e != nil || !f.IsDir() {
			return false
		}
		s, ok := f.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != 0 || s.Gid != 0 || f.Mode().Perm() != 0755 || f.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return false
		}
	}
	return true
}

type planningInputs struct {
	profile     planningProfile
	observation Credential
	change      Credential
}

// Read both verifier files under one checked directory before binding.
func readPlanningInputs(gid uint32, packaged, changes bool) (inputs planningInputs, failure error) {
	if !planningAncestors() {
		return planningInputs{}, ErrPlanning
	}
	before, e := os.Lstat(planningDirectory)
	if e != nil || !planningMetadata(before, gid, true) {
		return planningInputs{}, ErrPlanning
	}
	r, e := os.OpenRoot(planningDirectory)
	if e != nil {
		return planningInputs{}, ErrPlanning
	}
	defer func() {
		if r.Close() != nil {
			inputs, failure = planningInputs{}, ErrPlanning
		}
	}()
	held, e := r.Stat(".")
	if e != nil || !planningMetadata(held, gid, true) || !samePlanningSnapshot(before, held) {
		return planningInputs{}, ErrPlanning
	}
	raw, e := readPlanningFile(r, planningFile, gid)
	if e != nil {
		return planningInputs{}, ErrPlanning
	}
	defer clear(raw)
	inputs.profile, e = parsePlanningProfile(raw)
	if e != nil {
		return planningInputs{}, ErrPlanning
	}
	if packaged {
		obs, err := readPlanningFile(r, "observation.sha256", gid)
		if err != nil {
			return planningInputs{}, ErrPlanning
		}
		defer clear(obs)
		inputs.observation, err = parseObservationVerifier(obs)
		if err != nil || !inputs.profile.distinctFrom(inputs.observation) {
			return planningInputs{}, ErrPlanning
		}
	}
	if changes {
		data, err := readPlanningFile(r, "changes.sha256", gid)
		if err != nil {
			return planningInputs{}, ErrPlanning
		}
		defer clear(data)
		inputs.change, err = parseObservationVerifier(data)
		if err != nil || !packaged || !inputs.profile.distinctFrom(inputs.change) || inputs.change == inputs.observation {
			return planningInputs{}, ErrPlanning
		}
	}
	end, e := r.Stat(".")
	if e != nil || !planningMetadata(end, gid, true) || !samePlanningSnapshot(held, end) {
		return planningInputs{}, ErrPlanning
	}
	current, e := os.Lstat(planningDirectory)
	if e != nil || !planningMetadata(current, gid, true) || !samePlanningSnapshot(end, current) || !planningAncestors() {
		return planningInputs{}, ErrPlanning
	}
	return inputs, nil
}

func readPlanningFile(r *os.Root, name string, gid uint32) (data []byte, failure error) {
	named, e := r.Lstat(name)
	if e != nil || !planningMetadata(named, gid, false) || named.Size() <= 0 || named.Size() > 4096 {
		return nil, ErrPlanning
	}
	f, e := r.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrPlanning
	}
	defer func() {
		if f.Close() != nil {
			data, failure = nil, ErrPlanning
		}
	}()
	opened, e := f.Stat()
	if e != nil || !planningMetadata(opened, gid, false) || !samePlanningSnapshot(named, opened) {
		return nil, ErrPlanning
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || int64(len(raw)) != opened.Size() || len(raw) > 4096 {
		return nil, ErrPlanning
	}
	after, e := f.Stat()
	if e != nil || !planningMetadata(after, gid, false) || !samePlanningSnapshot(opened, after) {
		return nil, ErrPlanning
	}
	final, e := r.Lstat(name)
	if e != nil || !planningMetadata(final, gid, false) || !samePlanningSnapshot(after, final) {
		return nil, ErrPlanning
	}
	return raw, nil
}

func roleID(s string) (uint32, bool) {
	n, e := strconv.ParseUint(s, 10, 32)
	return uint32(n), e == nil && n != 0 && n != 1<<32-1 && strconv.FormatUint(n, 10) == s
}

// newAuthorityReader refuses development identities. Actual fresh account placement and Core
// production confinement remain separate prerequisites; this creates neither.
func newAuthorityReader() (*authorityReader, error) {
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || release != "8.0" {
		return nil, ErrPlanning
	}
	u, e := user.Lookup("_arxcore")
	if e != nil || u.Username != "_arxcore" || u.HomeDir != "/var/empty" {
		return nil, ErrPlanning
	}
	uid, a := roleID(u.Uid)
	gid, b := roleID(u.Gid)
	if !a || !b || uid == 65534 || gid == 65534 || uid >= 32764 && uid <= 32767 || gid >= 32764 && gid <= 32767 ||
		uint32(os.Getuid()) != uid || uint32(os.Geteuid()) != uid || uint32(os.Getgid()) != gid || uint32(os.Getegid()) != gid {
		return nil, ErrPlanning
	}
	v, e := user.LookupId(u.Uid)
	if e != nil || v.Username != u.Username || v.Uid != u.Uid || v.Gid != u.Gid {
		return nil, ErrPlanning
	}
	g, e := user.LookupGroup("_arxcore")
	if e != nil || g.Gid != u.Gid {
		return nil, ErrPlanning
	}
	h, e := user.LookupGroupId(u.Gid)
	if e != nil || h.Name != "_arxcore" {
		return nil, ErrPlanning
	}
	groups, e := os.Getgroups()
	if e != nil {
		return nil, ErrPlanning
	}
	for _, group := range groups {
		if uint32(group) != gid {
			return nil, ErrPlanning
		}
	}
	for _, name := range []string{"_arxcmp", "_arxverify"} {
		other, e := user.Lookup(name)
		if e != nil || other.Uid == u.Uid || other.Gid == u.Gid {
			return nil, ErrPlanning
		}
	}
	return &authorityReader{uid: uid, gid: gid}, nil
}

func inspectGuardian(gid uint32) (os.FileInfo, error) {
	for _, path := range []string{"/", "/var", "/var/run", "/var/run/arxwall-guardian"} {
		f, e := os.Lstat(path)
		if e != nil || !f.IsDir() {
			return nil, ErrPlanning
		}
		s, ok := f.Sys().(*syscall.Stat_t)
		mode, group := os.FileMode(0755), uint32(0)
		if path == "/var/run/arxwall-guardian" {
			mode, group = 0750, gid
		}
		if !ok || s.Uid != 0 || s.Gid != group || f.Mode().Perm() != mode || f.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return nil, ErrPlanning
		}
	}
	f, e := os.Lstat(guardianEndpoint)
	if e != nil {
		return nil, ErrPlanning
	}
	s, ok := f.Sys().(*syscall.Stat_t)
	if !ok || f.Mode()&os.ModeSocket == 0 || f.Mode().Perm() != 0660 || s.Uid != 0 || s.Gid != gid || s.Nlink != 1 || f.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, ErrPlanning
	}
	return f, nil
}

func (p *Planner) current() bool {
	if p == nil || p.reader == nil || p.profile.principal == ([32]byte{}) || p.profile.verifier == ([32]byte{}) {
		return false
	}
	r := p.reader
	if r.uid == 0 || r.gid == 0 || uint32(os.Getuid()) != r.uid || uint32(os.Geteuid()) != r.uid || uint32(os.Getgid()) != r.gid || uint32(os.Getegid()) != r.gid {
		return false
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if uint32(g) != r.gid {
			return false
		}
	}
	return true
}

// LoadPlanner requires the existing dedicated account and a protected, preinstalled
// verifier. Finish the read and close all files before opening the server listener.
func LoadPlanner() (*Planner, error) {
	reader, err := newAuthorityReader()
	if err != nil {
		return nil, ErrPlanning
	}
	inputs, err := readPlanningInputs(reader.gid, false, false)
	if err != nil {
		return nil, ErrPlanning
	}
	return &Planner{profile: inputs.profile, reader: reader}, nil
}

// ListenPlanning loads and closes the protected profile and checks credential
// separation before binding. The caller owns the cache and must run Serve,
// including when its context is already cancelled, to release the listener.
func ListenPlanning(address string, cache *observation.Cache, credential Credential) (*Server, string, error) {
	planner, err := LoadPlanner()
	if err != nil || !planner.profile.distinctFrom(credential) {
		return nil, "", ErrPlanning
	}
	return listenAdmitted(address, cache, credential, planner)
}

func listenAdmitted(address string, cache *observation.Cache, credential Credential, planner *Planner) (*Server, string, error) {
	if cache == nil {
		return nil, "", ErrListener
	}
	listener, err := Listen(address)
	if err != nil {
		return nil, "", ErrListener
	}
	server, err := NewPlanningServer(listener, cache, credential, planner)
	if err != nil {
		if listener.Close() != nil {
			return nil, "", ErrListener
		}
		return nil, "", err
	}
	return server, listener.Addr().String(), nil
}

// NewPlanningServer explicitly opts in on the existing management listener.
// Normal Core startup and NewServer do not expose this route.
func NewPlanningServer(listener net.Listener, cache *observation.Cache, credential Credential, planner *Planner) (*Server, error) {
	if !planner.current() || !planner.profile.distinctFrom(credential) {
		return nil, ErrPlanning
	}
	s, err := NewServer(listener, cache, credential)
	if err != nil {
		return nil, err
	}
	s.http.Handler.(*handler).planner = planner
	return s, nil
}

func (p *Planner) readAuthority(ctx context.Context) (planningDocument, error) {
	req := authorityRequest()
	raw, e := p.exchange(ctx, req[:], 256)
	if e != nil {
		return planningDocument{}, e
	}
	return authorityDocument(p.profile.principal, raw)
}
func (p *Planner) exchange(ctx context.Context, request []byte, limit int) (doc []byte, err error) {
	if ctx == nil || ctx.Err() != nil || !p.current() {
		return doc, ErrPlanning
	}
	r := p.reader
	if !r.mu.TryLock() {
		return doc, ErrPlanning
	}
	defer r.mu.Unlock()
	if r.uncertain {
		return doc, ErrPlanning
	}
	timeout := 4 * time.Second
	switch request[8] {
	case 11:
		// Opening the LAN review also checks the installed map and creates
		// its listener. Allow time for the one acknowledgement under boot
		// load. The outer call still bounds both reads and this exchange.
		timeout = 8 * time.Second
	case 12:
		timeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	before, e := inspectGuardian(r.gid)
	if e != nil {
		return doc, ErrPlanning
	}
	var d net.Dialer
	conn, e := d.DialContext(ctx, "unix", guardianEndpoint)
	if e != nil {
		return doc, ErrPlanning
	}
	finish := closeOnCancel(ctx, conn)
	defer func() {
		closeErr := finish()
		if closeErr != nil {
			r.uncertain = true
		}
		if closeErr != nil || ctx.Err() != nil {
			doc, err = nil, ErrPlanning
		}
	}()
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return doc, ErrPlanning
	}
	deadline, _ := ctx.Deadline()
	if u.SetDeadline(deadline) != nil {
		return doc, ErrPlanning
	}
	after, check := inspectGuardian(r.gid)
	if check != nil || !os.SameFile(before, after) || !guardianPeer(u) {
		return doc, ErrPlanning
	}
	raw, e := guardianExchange(u, request, limit)
	if e != nil {
		return doc, ErrPlanning
	}
	last, check := inspectGuardian(r.gid)
	if check != nil || !os.SameFile(before, last) || !p.current() {
		return doc, ErrPlanning
	}
	return raw, nil
}

func guardianPeer(u *net.UnixConn) bool {
	peer, err := openbsd.PeerIdentity(u)
	return err == nil && peer.UID == 0 && peer.GID == 0
}

// Cancellation and normal completion share one close and its result.
func closeOnCancel(ctx context.Context, conn net.Conn) func() error {
	var once sync.Once
	var err error
	closeOwned := func() { once.Do(func() { err = conn.Close() }) }
	stop := context.AfterFunc(ctx, closeOwned)
	return func() error { stop(); closeOwned(); return err }
}

// Supply room for a control header only. Refuse all ancillary data and
// truncated replies. Require the exact frame and EOF.
func authorityExchange(u *net.UnixConn) ([]byte, error) {
	req := authorityRequest()
	return guardianExchange(u, req[:], 256)
}
func guardianExchange(u *net.UnixConn, req []byte, limit int) ([]byte, error) {
	if n, e := u.Write(req); e != nil || n != len(req) || u.CloseWrite() != nil {
		return nil, ErrPlanning
	}
	raw := make([]byte, limit+1)
	oob := make([]byte, syscall.CmsgLen(0))
	for at := 0; ; {
		n, control, flags, _, e := u.ReadMsgUnix(raw[at:], oob)
		if control != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || n < 0 || n >= len(raw)-at {
			return nil, ErrPlanning
		}
		at += n
		if errors.Is(e, io.EOF) && (at == limit || req[8] == 12 && at >= 512) {
			return raw[:at], nil
		}
		if e != nil || n == 0 {
			return nil, ErrPlanning
		}
	}
}

// SelectedGateway returns service inputs only for an idle installed guardian
// whose current confirmed policy exactly matches the supplied candidate.
func SelectedGateway(ctx context.Context, raw []byte) (gateway.Bundle, error) {
	reader, e := newAuthorityReader()
	if e != nil {
		return gateway.Bundle{}, ErrPlanning
	}
	inputs, e := readPlanningInputs(reader.gid, true, false)
	if e != nil {
		return gateway.Bundle{}, ErrPlanning
	}
	p := Planner{profile: inputs.profile, reader: reader}
	return selectedGateway(ctx, raw, p.profile.principal, p.exchange)
}
