// SPDX-License-Identifier: BSD-3-Clause
package ntpdstatus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func rootPeer(*net.UnixConn) (openbsd.Identity, error) { return openbsd.Identity{}, nil }
func connected(t *testing.T, serve func(*net.UnixConn)) *net.UnixConn {
	t.Helper()
	// The Unix socket pathname cap is smaller than some Darwin testing temp roots.
	dir, err := os.MkdirTemp("/tmp", "arx-ntpd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		serve(conn)
	}()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		conn.Close()
		listener.Close()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Error("fixture owner did not finish")
		}
	})
	return conn
}
func receiveRequest(t *testing.T, conn *net.UnixConn) {
	t.Helper()
	data, err := io.ReadAll(io.LimitReader(conn, 9))
	if err != nil || string(data) != "AXNT\x01\x01\x00\x00" {
		t.Error("request not exact frame plus EOF")
	}
}
func TestConnectedFrameEOFAndErrorClassification(t *testing.T) {
	for _, test := range []struct {
		name  string
		reply []byte
		want  bool
		err   error
	}{
		{"unsynchronized", []byte("AXNS\x01\x00\x00\x00"), false, nil},
		{"synchronized", []byte("AXNS\x01\x01\x00\x00"), true, nil},
		{"busy", []byte("AXNS\x01\x02\x00\x00"), false, ErrBusy},
		{"unknown", []byte("AXNS\x01\x03\x00\x00"), false, ErrFrame},
		{"version", []byte("AXNS\x02\x01\x00\x00"), false, ErrFrame},
		{"reserved", []byte("AXNS\x01\x01\x00\x01"), false, ErrFrame},
		{"truncated", []byte("AXNS\x01\x01\x00"), false, ErrFrame},
		{"prefix", []byte("AXXX\x01\x01\x00\x00"), false, ErrFrame},
		{"empty", nil, false, ErrTransport},
		{"extra", []byte("AXNS\x01\x01\x00\x00!"), false, ErrLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn := connected(t, func(c *net.UnixConn) {
				receiveRequest(t, c)
				for _, b := range test.reply {
					if _, err := c.Write([]byte{b}); err != nil {
						break
					}
				}
			})
			value, err := readConnected(context.Background(), conn, rootPeer)
			if value != test.want || !errors.Is(err, test.err) {
				t.Fatalf("result %v, %v", value, err)
			}
		})
	}
}

// The absolute deadline has passed, but cancellation has not been delivered.
type expiredBudget struct{ context.Context }

func (expiredBudget) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestExpiredBudgetBeforeClientAndPeerChecks(t *testing.T) {
	ctx := expiredBudget{context.Background()}
	if value, err := (&Client{}).Read(ctx); value || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expired client read: %v, %v", value, err)
	}
	conn := connected(t, func(*net.UnixConn) {})
	value, err := readConnected(ctx, conn, func(*net.UnixConn) (openbsd.Identity, error) {
		t.Error("peer lookup started after deadline")
		return openbsd.Identity{}, ErrPeer
	})
	if value || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expired connected read: %v, %v", value, err)
	}
}

func TestCancellationDuringPeerCheckSendsNoRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := connected(t, func(c *net.UnixConn) {
		var first [1]byte
		if n, err := c.Read(first[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Errorf("expected EOF without request, got %d bytes and %v", n, err)
		}
	})
	value, err := readConnected(ctx, conn, func(c *net.UnixConn) (openbsd.Identity, error) {
		cancel()
		return rootPeer(c)
	})
	_ = conn.Close()
	if value || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled peer check: %v, %v", value, err)
	}
}

func TestDeadlineCancellationAndPeerBeforeRequest(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		conn := connected(t, func(c *net.UnixConn) {
			receiveRequest(t, c)
			_, _ = c.Write([]byte("AXNS\x01\x01\x00\x00"))
			if cancelled {
				cancel()
			}
			<-ctx.Done()
		})
		value, err := readConnected(ctx, conn, rootPeer)
		cancel()
		want := context.DeadlineExceeded
		if cancelled {
			want = context.Canceled
		}
		if value || !errors.Is(err, want) {
			t.Fatal("prefix without EOF accepted", value, err)
		}
	}
	var bytes atomic.Int32
	conn := connected(t, func(c *net.UnixConn) { var data [9]byte; n, _ := c.Read(data[:]); bytes.Store(int32(n)) })
	_, err := readConnected(context.Background(), conn, func(*net.UnixConn) (openbsd.Identity, error) { return openbsd.Identity{UID: 65534, GID: 65534}, nil })
	_ = conn.Close()
	if !errors.Is(err, ErrPeer) || bytes.Load() != 0 {
		t.Fatal("request preceded peer admission")
	}
}
func TestActuallySentRightsAreRefusedWithoutLeaks(t *testing.T) {
	for _, count := range []int{1, 16, 64} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			pipe, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pipe.Close()
			defer writer.Close()
			sent := make(chan error, 1)
			conn := connected(t, func(c *net.UnixConn) {
				receiveRequest(t, c)
				rights := make([]int, count)
				for i := range rights {
					rights[i] = int(writer.Fd())
				}
				n, _, err := c.WriteMsgUnix([]byte("AXNS\x01\x01\x00\x00"), syscall.UnixRights(rights...), nil)
				if n != 8 && err == nil {
					err = ErrTransport
				}
				sent <- err
				_ = writer.Close()
			})
			value, err := readConnected(context.Background(), conn, rootPeer)
			if errSend := <-sent; errSend != nil {
				t.Fatal("rights were not actually sent", errSend)
			}
			if value || !errors.Is(err, ErrFrame) {
				t.Fatal("rights accepted", value, err)
			}
			_ = conn.Close()
			if err = pipe.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			if _, err = pipe.Read(b[:]); !errors.Is(err, io.EOF) {
				t.Fatal("installed right leaked", err)
			}
		})
	}
}
func TestClientEntryAndUnsupported(t *testing.T) {
	var nilClient *Client
	if _, err := nilClient.Read(context.Background()); !errors.Is(err, ErrClient) {
		t.Fatal(err)
	}
	client := &Client{}
	if _, err := client.Read(nil); !errors.Is(err, ErrClient) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Read(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !supported() {
		if _, err := client.Read(context.Background()); !errors.Is(err, openbsd.ErrUnavailable) {
			t.Fatal(err)
		}
	}
}
func FuzzStatusFrame(f *testing.F) {
	for _, s := range []string{"", "AXNS\x01\x00\x00\x00", "AXNS\x01\x01\x00\x00", "AXNS\x01\x02\x00\x00", "AXNS\x01\x01\x00\x00!"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := decode(b)
		if v && err != nil {
			t.Fatal("failed frame became synchronized")
		}
		if err == nil && (len(b) != 8 || string(b[:5]) != "AXNS\x01" || b[5] > 1 || b[6] != 0 || b[7] != 0) {
			t.Fatal("unrecognized frame accepted")
		}
	})
}

func TestTruncatedKernelRightsPrefixIsClosed(t *testing.T) {
	pipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	owned := make([]int, 4)
	for i := range owned {
		owned[i], err = syscall.Dup(int(writer.Fd()))
		if err != nil {
			t.Fatal(err)
		}
	}
	control := syscall.UnixRights(owned...)
	// The kernel may return a prefix while keeping the full header cmsg_len.
	if runtime.GOOS != "darwin" {
		control = syscall.UnixRights(owned[:2]...)
	}
	closeRights(control[:syscall.CmsgLen(0)+2*4])
	for _, fd := range owned[:2] {
		if _, err := syscall.Dup(fd); !errors.Is(err, syscall.EBADF) {
			t.Fatal("truncated prefix remained installed")
		}
	}
	for _, fd := range owned[2:] {
		_ = syscall.Close(fd)
	}
	_ = writer.Close()
	_ = pipe.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := pipe.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatal("right leaked", err)
	}
}

// Lower only an owned test subprocess's soft limit. The parent test process and
// actual Core limits are unchanged. A kernel refusal/partial ancillary delivery
// must produce no fact and leave no writer reference installed or queued.
func TestDescriptorPressureRejectsWithoutLeaks(t *testing.T) {
	if os.Getenv("ARX_NTPD_PRESSURE_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDescriptorPressureRejectsWithoutLeaks$", "-test.timeout=8s")
		command.Env = append(os.Environ(), "ARX_NTPD_PRESSURE_CHILD=1")
		data, err := command.CombinedOutput()
		if err != nil || ctx.Err() != nil || !strings.Contains(string(data), "PASS") {
			t.Fatal("owned pressure subprocess failed", string(data))
		}
		return
	}
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	limit.Cur = 128
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	pipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	defer writer.Close()
	release := make(chan struct{})
	ready := make(chan struct{})
	sent := make(chan error, 1)
	done := make(chan struct{})
	conn := connected(t, func(c *net.UnixConn) {
		defer close(done)
		close(ready)
		receiveRequest(t, c)
		<-release
		rights := make([]int, 64)
		for i := range rights {
			rights[i] = int(writer.Fd())
		}
		n, _, err := c.WriteMsgUnix([]byte("AXNS\x01\x01\x00\x00"), syscall.UnixRights(rights...), nil)
		if n != 8 && err == nil {
			err = ErrTransport
		}
		_ = writer.Close()
		sent <- err
	})
	<-ready
	var owned []*os.File
	for range 256 {
		f, err := os.Open("/dev/null")
		if errors.Is(err, syscall.EMFILE) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		owned = append(owned, f)
	}
	if len(owned) < 8 {
		t.Fatal("pressure fixture did not fill descriptors")
	}
	// Leave four slots, less than the actually sent 64 rights.
	for _, f := range owned[len(owned)-4:] {
		_ = f.Close()
	}
	owned = owned[:len(owned)-4]
	close(release)
	value, err := readConnected(context.Background(), conn, rootPeer)
	if sendErr := <-sent; sendErr != nil {
		t.Fatal("pressure rights were not actually sent", sendErr)
	}
	if value || err == nil {
		t.Fatal("descriptor pressure accepted a fact")
	}
	_ = conn.Close()
	<-done
	for _, f := range owned {
		_ = f.Close()
	}
	_ = pipe.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := pipe.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatal("pressure left a descriptor installed", err)
	}
}
