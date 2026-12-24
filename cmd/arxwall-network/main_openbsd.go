// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

const (
	config  = "/etc/arxwall/network/"
	run     = "/var/run/arxwall-network/"
	current = "/etc/arxwall/policy-state/current.record"
	leases  = "/var/db/arxwall-network/leases"
)

func trusted(path string) ([]byte, error) {
	f, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st := f.Sys().(*syscall.Stat_t)
	if f.Mode() != 0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || f.Size() > 256*1024 {
		return nil, errProfile
	}
	return os.ReadFile(path)
}

func load() (registry, error) {
	var r registry
	base, e := trusted(config + "baseline")
	if e != nil {
		return r, e
	}
	r.baseline = strings.TrimSpace(string(base))
	if b, e := hex.DecodeString(r.baseline); e != nil || len(b) != 32 {
		return r, errProfile
	}
	initial, e := trusted(config + "initial.json")
	if e != nil {
		return r, e
	}
	if _, r.initial, e = profile(initial); e != nil {
		return r, e
	}
	entries, e := os.ReadDir(config)
	if e != nil || len(entries) > 66 {
		return r, errProfile
	}
	r.profiles = make(map[string]gateway.Bundle)
	for _, f := range entries {
		if f.Name() == "baseline" || f.Name() == "initial.json" {
			continue
		}
		raw, e := trusted(config + f.Name())
		if e != nil {
			return r, e
		}
		key, b, e := profile(raw)
		if e != nil || key+".json" != f.Name() || key == r.baseline || !compatible(r.initial, b) {
			return r, errProfile
		}
		r.profiles[key] = b
	}
	return r, nil
}

func command(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("%s: %w: %.180s", name, e, out)
	}
	return string(out), nil
}

func replace(name string, data []byte) error {
	tmp := run + name + ".next"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, run+name)
}

func (r registry) owns(name, addr string) bool {
	for _, b := range r.profiles {
		for _, l := range links(b) {
			if l.Name == name && l.IPv4 == addr {
				return true
			}
		}
	}
	for _, l := range links(r.initial) {
		if l.Name == name && l.IPv4 == addr {
			return true
		}
	}
	return false
}

func (r registry) addresses(l gateway.Link) (string, error) {
	dev, e := net.InterfaceByName(l.Name)
	if e != nil {
		return "", e
	}
	ips, e := dev.Addrs()
	if e != nil {
		return "", e
	}
	v4 := ""
	v6 := l.IPv6 == ""
	for _, a := range ips {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			return "", e
		}
		if p.Addr().Is4() {
			if v4 != "" || !r.owns(l.Name, p.String()) {
				return "", errProfile
			}
			v4 = p.String()
		} else if p.String() == l.IPv6 {
			v6 = true
		}
	}
	if !v6 || dev.Flags&net.FlagUp == 0 {
		return "", errProfile
	}
	return v4, nil
}

func (r registry) route(b gateway.Bundle, repair bool) error {
	out, e := command("/sbin/route", "-n", "show", "-inet")
	if e != nil {
		return e
	}
	action, err := r.routeAction(b, out)
	if err != nil || action == "" {
		return err
	}
	if !repair {
		return errProfile
	}
	_, e = command("/sbin/route", "-qn", action, "-inet", "default", b.NextHop)
	return e
}

func (r registry) network(b gateway.Bundle, repair bool) error {
	// Never delete an unregistered alias or redirect an unrelated default.
	var change []gateway.Link
	for _, l := range links(b) {
		addr, err := r.addresses(l)
		if err != nil {
			return fmt.Errorf("%s address: %w", l.Name, err)
		}
		if addr != l.IPv4 {
			change = append(change, l)
		}
	}
	if !repair && len(change) > 0 {
		return errProfile
	}
	if len(change) > 0 {
		out, err := command("/sbin/route", "-n", "show", "-inet")
		if err != nil {
			return err
		}
		if _, err := r.routeAction(b, out); err != nil {
			return err
		}
	}
	for _, l := range change {
		if _, err := command("/sbin/ifconfig", l.Name, "inet", l.IPv4); err != nil {
			return err
		}
	}
	// OpenBSD removes routes associated with the old WAN address.
	// Resolve the default again after ifconfig, including on recovery.
	if err := r.route(b, repair); err != nil {
		return fmt.Errorf("default route: %w", err)
	}
	if repair {
		return r.network(b, false)
	}
	return nil
}

type group struct {
	children []*exec.Cmd
	done     chan struct{}
}

func (g *group) stop() {
	_ = os.Remove(run + "ready")
	for _, c := range g.children {
		_ = c.Process.Signal(syscall.SIGTERM)
	}
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	for range g.children {
		select {
		case <-g.done:
		case <-timer.C:
			for _, c := range g.children {
				_ = c.Process.Kill()
			}
			<-g.done
		}
	}
	*g = group{}
}

func (g *group) start(b gateway.Bundle) error {
	for name, data := range map[string]string{"unbound": b.Unbound, "dhcpd": b.DHCPD, "rad": b.RAD} {
		if e := replace(name+".conf", []byte(data)); e != nil {
			return e
		}
	}
	lan, dmz := b.Internal[0].Name, b.Internal[1].Name
	for _, args := range [][]string{
		{"/usr/sbin/unbound-checkconf", run + "unbound.conf"},
		{"/usr/sbin/dhcpd", "-n", "-c", run + "dhcpd.conf", lan, dmz},
		{"/usr/sbin/rad", "-n", "-f", run + "rad.conf"},
	} {
		if _, err := command(args[0], args[1:]...); err != nil {
			return err
		}
	}
	done := make(chan struct{}, 3)
	g.done = done
	for _, args := range [][]string{
		{"/usr/sbin/unbound", "-d", "-c", run + "unbound.conf"},
		{"/usr/sbin/dhcpd", "-d", "-c", run + "dhcpd.conf", "-l", leases, lan, dmz},
		{"/usr/sbin/rad", "-d", "-f", run + "rad.conf"},
	} {
		c := exec.Command(args[0], args[1:]...)
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			return err
		}
		g.children = append(g.children, c)
		go func() { _ = c.Wait(); done <- struct{}{} }()
	}
	return nil
}

func (g *group) failed() bool {
	select {
	case <-g.done:
		g.done <- struct{}{}
		return true
	default:
		return false
	}
}

func (r registry) supervise(ctx context.Context) {
	var g group
	defer g.stop()
	var applied []byte
	var id string
	var serving bool
	var next time.Time
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if g.failed() {
			log.Print("service exited")
			g.stop()
			applied = nil
			next = time.Now().Add(time.Second)
		}
		req, e := trusted(run + "request")
		sel, err := trusted(current)
		if e != nil || err != nil {
			g.stop()
			applied = nil
			continue
		}
		b, on, err := r.resolve(req, sel)
		if err != nil {
			// P publication precedes the last observed-listener check.
			// Preserve only its immediate predecessor during that window.
			if !preparing(applied, req, sel) {
				g.stop()
				applied = nil
			}
			continue
		}
		if !bytes.Equal(req, applied) {
			// A terminal for the same service bundle needs a fresh
			// acknowledgement but no restart or idle polling delay.
			if len(applied) > 0 {
				next = time.Time{}
			}
			if len(applied) == 0 || id != b.ID || serving != on {
				if len(applied) == 0 && time.Now().Before(next) {
					continue
				}
				g.stop()
				applied = nil
				err = r.network(b, true)
				if err == nil && on {
					err = g.start(b)
				}
				if err != nil {
					log.Print(err)
					g.stop()
					next = time.Now().Add(3 * time.Second)
					continue
				}
				next = time.Now().Add(2 * time.Second)
			}
			applied = req
			id, serving = b.ID, on
		}
		if !time.Now().Before(next) {
			err = r.network(b, false)
			if err == nil && on {
				var out string
				out, err = command("/usr/bin/netstat", "-an", "-f", "inet")
				for _, l := range b.Internal {
					ip := netip.MustParsePrefix(l.IPv4).Addr().String()
					if !strings.Contains(out, ip+".53 ") {
						err = errors.New("DNS listener missing")
					}
				}
			}
			if err == nil && !g.failed() {
				if s, e := trusted(current); e == nil && bytes.Equal(s, sel) {
					err = replace("ready", req)
				}
			}
			if err != nil {
				log.Print(err)
				g.stop()
				applied = nil
			}
			interval := 10 * time.Second
			if err != nil || sel[80] == 'P' {
				interval = 2 * time.Second
			}
			next = time.Now().Add(interval)
		}
	}
}

func main() {
	syscall.Umask(0077)
	if len(os.Args) != 1 || os.Geteuid() != 0 {
		os.Exit(78)
	}
	for _, dir := range []string{config, run, "/var/db/arxwall-network/"} {
		info, err := os.Lstat(strings.TrimSuffix(dir, "/"))
		if err != nil || info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Gid != 0 {
			log.Fatal("unsafe network directory")
		}
	}
	lock, e := os.OpenFile(run+"lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		os.Exit(78)
	}
	defer lock.Close()
	_ = os.Remove(run + "ready")
	r, e := load()
	if e != nil {
		log.Fatal(e)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	r.supervise(ctx)
}
