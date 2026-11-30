// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// limitBuffer rejects excess output during the read, not after allocation.
type limitBuffer struct {
	data  []byte
	limit int
}

func cleanEnvironment() []string {
	return []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LANG=C", "LC_ALL=C", "TZ=UTC", "GOMAXPROCS=4"}
}

func (b *limitBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-len(b.data) {
		return 0, errContract
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
func command(ctx context.Context, binary string, args ...string) ([]byte, bool) {
	return commandAs(ctx, nil, binary, args...)
}
func commandAs(ctx context.Context, user *syscall.Credential, binary string, args ...string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = cleanEnvironment()
	c.Stderr = io.Discard
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: user}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	out := &limitBuffer{limit: 2 << 20}
	c.Stdout = out
	err := c.Run()
	return out.data, err == nil && ctx.Err() == nil
}
func executable(s string) bool {
	if !filepath.IsAbs(s) || filepath.Clean(s) != s {
		return false
	}
	f, err := os.Lstat(s)
	return err == nil && f.Mode().IsRegular() && f.Mode().Perm()&0111 != 0
}
func authority(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.Addr().IsLoopback() && !ap.Addr().Is4In6() && ap.Addr().Zone() == "" && ap.Port() != 0 && ap.String() == s
}

type service struct {
	cmd      *exec.Cmd
	done     chan struct{}
	err      error
	endpoint string
	once     sync.Once
	stopErr  error
}

func start(ctx context.Context, binary, prefix string, args ...string) (*service, error) {
	return startAs(ctx, nil, binary, prefix, args...)
}
func startAs(ctx context.Context, user *syscall.Credential, binary, prefix string, args ...string) (*service, error) {
	return startInJail(ctx, user, "", binary, prefix, args...)
}

// A private native fixture jail changes no host executable or product selector.
func startInJail(ctx context.Context, user *syscall.Credential, jail, binary, prefix string, args ...string) (*service, error) {
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = cleanEnvironment()
	c.Stderr = io.Discard
	diagnostic := &limitBuffer{limit: 1024}
	if jail != "" {
		c.Dir = "/"
		c.Stderr = diagnostic
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: user, Chroot: jail}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 2 * time.Second
	stdout, err := c.StdoutPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		if jail != "" {
			return nil, fmt.Errorf("private fixture launch: %w", err)
		}
		return nil, errContract
	}
	s := &service{cmd: c, done: make(chan struct{})}
	line := make(chan string, 1)
	go func() { v, _ := bufio.NewReader(io.LimitReader(stdout, 256)).ReadString('\n'); line <- v }()
	go func() { s.err = c.Wait(); close(s.done) }()
	select {
	case v := <-line:
		if strings.HasPrefix(v, prefix) {
			s.endpoint = strings.TrimSuffix(strings.TrimPrefix(v, prefix), "\n")
		}
	case <-time.After(30 * time.Second):
	case <-ctx.Done():
	}
	if !authority(s.endpoint) {
		s.kill()
		if jail != "" {
			return nil, fmt.Errorf("private fixture startup: %s", strings.TrimSpace(string(diagnostic.data)))
		}
		return nil, errContract
	}
	return s, nil
}
func (s *service) kill() {
	select {
	case <-s.done:
		return
	default:
	}
	_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
	<-s.done
}
func (s *service) stop() error {
	s.once.Do(func() {
		select {
		case <-s.done:
			s.stopErr = errContract
			return
		default:
		}
		if s.cmd.Process.Signal(syscall.SIGTERM) != nil {
			s.kill()
			s.stopErr = errContract
			return
		}
		select {
		case <-s.done:
			s.stopErr = s.err
		case <-time.After(30 * time.Second):
			s.kill()
			s.stopErr = errContract
		}
		if s.stopErr == nil {
			l, e := net.Listen("tcp", s.endpoint)
			if e != nil {
				s.stopErr = errContract
			} else {
				l.Close()
			}
		}
	})
	return s.stopErr
}
