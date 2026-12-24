// SPDX-License-Identifier: BSD-3-Clause
//go:build gatewayfixture

package gatewaytxn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

// Test-only adapter for a disposable disconnected guest. The harness creates
// exactly two point-to-point Ethernet pairs, never the appliance's real NICs.
type fixture struct {
	dir     string
	workers []*exec.Cmd
	active  []gateway.Link
}

func command(ctx context.Context, name string, args ...string) (string, error) {
	out, e := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("%s: %w: %.400s", name, e, out)
	}
	return string(out), nil
}

func (f *fixture) stage(ctx context.Context, b gateway.Bundle) (string, error) {
	if len(b.Internal) != 2 || b.Internal[0].Name != "pair48" || b.Internal[1].Name != "pair50" {
		return "", ErrDrift
	}
	dir := filepath.Join(f.dir, b.ID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	for name, body := range map[string]string{"dhcpd": b.DHCPD, "unbound": b.Unbound, "ntpd": b.NTPD, "rad": b.RAD} {
		if err := os.WriteFile(dir+"/"+name, []byte(body), 0600); err != nil {
			return "", err
		}
	}
	checks := [][]string{{"/usr/sbin/dhcpd", "-n", "-c", dir + "/dhcpd", "pair48", "pair50"}, {"/usr/sbin/unbound-checkconf", dir + "/unbound"}, {"/usr/sbin/ntpd", "-n", "-f", dir + "/ntpd"}}
	if b.RAD != "" {
		checks = append(checks, []string{"/usr/sbin/rad", "-n", "-f", dir + "/rad"})
	}
	for _, args := range checks {
		if _, err := command(ctx, args[0], args[1:]...); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func (f *fixture) Preflight(ctx context.Context, b gateway.Bundle) (Observations, error) {
	_, e := f.stage(ctx, b)
	return Observations{Topology: "isolated pairs", Policy: "unchanged guest PF", Ports: []string{"em0", "pair48", "pair50"}, Lease: "192.0.2.8/24", Routes: []string{}, VPN: []string{}, Delegation: "2001:db8:48::/60"}, e
}

func (f *fixture) stop() {
	for _, cmd := range f.workers {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	for _, cmd := range f.workers {
		_ = cmd.Wait()
	}
	f.workers = nil
}

func (f *fixture) Replace(ctx context.Context, b gateway.Bundle) error {
	dir, e := f.stage(ctx, b)
	if e != nil {
		return e
	}
	f.stop()
	for _, link := range f.active {
		for family, ip := range map[string]string{"inet": link.IPv4, "inet6": link.IPv6} {
			if ip == "" {
				continue
			}
			if _, e = command(ctx, "/sbin/ifconfig", link.Name, family, strings.Split(ip, "/")[0], "delete"); e != nil {
				return e
			}
		}
	}
	f.active = b.Internal
	for _, link := range b.Internal {
		if _, e = command(ctx, "/sbin/ifconfig", link.Name, "inet", link.IPv4); e != nil {
			return e
		}
		if link.IPv6 != "" {
			if _, e = command(ctx, "/sbin/ifconfig", link.Name, "inet6", link.IPv6); e != nil {
				return e
			}
		}
	}
	time.Sleep(2 * time.Second)
	services := [][]string{{"/usr/sbin/unbound", "-d", "-c", dir + "/unbound"}, {"/usr/sbin/dhcpd", "-d", "-c", dir + "/dhcpd", "-l", dir + "/leases", "pair48", "pair50"}}
	if b.RAD != "" {
		services = append(services, []string{"/usr/sbin/rad", "-d", "-f", dir + "/rad"})
	}
	if _, err := os.Stat(dir + "/leases"); errors.Is(err, os.ErrNotExist) {
		if e = os.WriteFile(dir+"/leases", nil, 0600); e != nil {
			return e
		}
	}
	for _, args := range services {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if e = cmd.Start(); e != nil {
			return e
		}
		f.workers = append(f.workers, cmd)
	}
	time.Sleep(time.Second)
	return ctx.Err()
}

func (f *fixture) Verify(ctx context.Context, b gateway.Bundle) error {
	for _, link := range b.Internal {
		s, e := command(ctx, "/sbin/ifconfig", link.Name)
		if e != nil {
			return e
		}
		if !strings.Contains(s, "inet "+strings.Split(link.IPv4, "/")[0]+" ") || link.IPv6 != "" && !strings.Contains(s, "inet6 "+strings.Split(link.IPv6, "/")[0]+" ") {
			return ErrDrift
		}
	}
	for _, svc := range []string{"unbound", "dhcpd", "rad"} {
		if svc == "rad" && b.RAD == "" {
			continue
		}
		if _, e := command(ctx, "/usr/bin/pgrep", "-x", svc); e != nil {
			return e
		}
	}
	for _, link := range b.Internal {
		for _, addr := range []string{link.IPv4, link.IPv6} {
			if addr == "" {
				continue
			}
			answer, e := command(ctx, "/usr/bin/dig", "+short", "+tries=1", "+time=2", "@"+strings.Split(addr, "/")[0], "localhost.", "A")
			if e != nil || strings.TrimSpace(answer) != "127.0.0.1" {
				return fmt.Errorf("local DNS on %s: %v %.120s", addr, e, answer)
			}
		}
	}
	return nil
}

func TestIsolatedGateway(t *testing.T) {
	if os.Getenv("ARX_GATEWAY_FIXTURE") != "disconnected-pairs" {
		t.Skip("requires isolated test harness")
	}
	dir, e := os.MkdirTemp("/home", "gateway-")
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	d := gateway.Defaults()
	d["lan"], d["dmz"] = "pair48", "pair50"
	baseline, _ := json.Marshal(d)
	if e = Initialize(root, baseline); e != nil {
		t.Fatal(e)
	}
	rt := &fixture{dir: dir}
	defer rt.stop()
	owner := New(root, rt)
	if e = owner.Recover(); e != nil {
		t.Fatal(e)
	}
	t.Log("baseline services ready")
	d["lan_addr"] = "192.168.51.1/24"
	d["dns"], d["forwarders"] = "forward", "192.168.51.2"
	d["delegation"] = "2001:db8:48::/60"
	next, _ := json.Marshal(d)
	ctx := context.Background()
	p, e := owner.Review(ctx, next)
	if e != nil {
		t.Fatal(e)
	}
	ready, reply := make(chan Challenge), make(chan Challenge)
	go func() { reply <- <-ready }()
	if e = owner.Apply(ctx, next, p, Exchange{ready, reply}); e != nil {
		t.Fatal(e)
	}
	t.Log("confirmed dual-stack services")
	owner = New(root, rt)
	if e = owner.Recover(); e != nil {
		t.Fatal(e)
	}
	p, e = owner.Review(ctx, baseline)
	if e != nil {
		t.Fatal(e)
	}
	owner.window = 14 * time.Second
	if e = owner.Apply(ctx, baseline, p, Exchange{}); !errors.Is(e, ErrRestored) || !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if _, e = owner.Review(ctx, baseline); e != nil {
		t.Fatal(e)
	}
	t.Log("timeout restored dual-stack services")
	if os.Getenv("ARX_GATEWAY_CLIENTS") == "yes" {
		clients(t)
	}
}

// The opposite ends live in separate routing domains. Never use DHCP or
// SLAAC on a guest management or external interface.
func clients(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	for _, name := range []string{"pair49", "pair51"} {
		for _, family := range []string{"inet", "inet6"} {
			if _, err := command(ctx, "/sbin/ifconfig", name, family, "autoconf"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct{ name, v4, v6 string }{
		{"pair49", "192.168.51.100", "2001:db8:48::/64"},
		{"pair51", "192.168.60.100", "2001:db8:48:1::/64"},
	} {
		var last string
		for {
			s, e := command(ctx, "/sbin/ifconfig", tc.name)
			if e != nil {
				t.Fatalf("client %s: %v, last configuration: %s", tc.name, e, last)
			}
			last = s
			prefix := netip.MustParsePrefix(tc.v6)
			found := false
			for _, line := range strings.Split(s, "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 || fields[0] != "inet6" {
					continue
				}
				a, err := netip.ParseAddr(fields[1])
				if err != nil || a.IsLinkLocalUnicast() {
					continue
				}
				if !prefix.Contains(a) {
					t.Fatalf("unexpected prefix on %s", tc.name)
				}
				found = true
			}
			if strings.Contains(s, "inet "+tc.v4+" ") && found && !strings.Contains(s, "tentative") {
				t.Log("client acquired DHCP and IPv6", tc.name)
				break
			}
			time.Sleep(time.Second)
		}
	}
}
