//go:build openbsd && amd64 && cgo && arxwall_installed_lab

// SPDX-License-Identifier: BSD-3-Clause

// Package installedplanning exercises a commissioned disposable guest only.
// The caller supplies a fresh profile and independent expected tuple before
// dropping privileges. No guardian fixture or product credential is embedded.
package installedplanning

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/arxwall-core/internal/management"
	"github.com/gonz0w/arxwall-core/internal/observation"
)

// Run separately under an ineligible user or with a refused profile.
func TestRefusedProfile(t *testing.T) {
	if p, e := management.LoadPlanner(); p != nil || !errors.Is(e, management.ErrPlanning) {
		t.Fatal("unexpected planner admission")
	}
}

func TestInstalledPolicyAuthority(t *testing.T) {
	// Fixed-size input from the guest only. No credential in argv, logs or URLs.
	// token seed | principal | epoch | sequence (big endian) | revision
	var data [136]byte
	defer clear(data[:])
	if _, err := io.ReadFull(os.Stdin, data[:]); err != nil {
		t.Fatal("missing qualification input")
	}
	var end [1]byte
	if n, err := os.Stdin.Read(end[:]); n != 0 || err != io.EOF {
		t.Fatal("extra qualification input")
	}
	token := base64.RawURLEncoding.EncodeToString(data[:32])
	want := fmt.Sprintf(`{"version":1,"principal":"%s","authority":{"epoch":"%s","sequence":"%d","confirmed_revision":"sha256:%s"}}`,
		hex.EncodeToString(data[32:64]), hex.EncodeToString(data[64:96]), binary.BigEndian.Uint64(data[96:104]), hex.EncodeToString(data[104:]))
	cache, err := observation.New()
	if err != nil {
		t.Fatal("cache initialization failed")
	}
	dir := t.TempDir()
	// TempDir inherits the role's umask. Core requires exactly 0700.
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal("cannot inspect the temporary credential directory")
	}
	t.Logf("temporary directory mode before securing it: %04o", info.Mode().Perm())
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal("cannot secure the temporary credential directory")
	}
	cred, err := management.CreateCredential(dir)
	if err != nil {
		t.Fatal("observation credential creation failed")
	}
	m1, err := os.ReadFile(dir + "/management.token")
	if err != nil {
		t.Fatal("observation credential read failed")
	}
	defer clear(m1)
	server, addr, err := management.ListenPlanning("127.0.0.1:0", cache, cred)
	if err != nil {
		t.Fatal("protected startup failed", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- cache.Run(ctx) }()
	go func() { done <- server.Serve(ctx) }()
	defer func() {
		cancel()
		for i := 0; i < 2; i++ {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Error("unclean server or cache shutdown")
			}
		}
		listener, err := management.Listen(addr)
		if err != nil {
			t.Error("listener still bound")
		} else {
			listener.Close()
		}
	}()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const path = "/api/v1/policy-authority"
	request := func(path, bearer string) (int, []byte) {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path, nil)
		if e != nil {
			return 0, nil
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, e := client.Do(req)
		if e != nil {
			return 0, nil
		}
		body, e := io.ReadAll(io.LimitReader(res.Body, 1025))
		if res.Body.Close() != nil || e != nil || len(body) > 1024 || res.Header.Get("Cache-Control") != "no-store" || !json.Valid(body) {
			return 0, nil
		}
		return res.StatusCode, bytes.TrimSpace(body)
	}
	for _, tc := range []struct {
		path, credential string
		status           int
	}{
		{path, "", 401}, {path, strings.TrimSpace(string(m1)), 403}, {"/api/v1/status", token, 401}, {path + "?extra", token, 400},
	} {
		status, body := request(tc.path, tc.credential)
		if status != tc.status || bytes.Contains(body, []byte("confirmed_revision")) || bytes.Contains(body, []byte(token)) {
			t.Fatalf("request boundary status %d, want %d without policy or credentials", status, tc.status)
		}
	}
	read := func() int {
		status, body := request(path, token)
		if status == 200 && string(body) == want {
			return status
		}
		if status == 503 && string(body) == `{"version":1,"error":{"code":"policy_authority_unavailable","message":"Policy authority unavailable."}}` {
			return status
		}
		return -status
	}
	if got := read(); got != 200 {
		t.Fatalf("first read did not match selected manifest (result %d)", got)
	}
	const count = 8
	results := make(chan int, count)
	start := make(chan struct{})
	for i := 0; i < count; i++ {
		go func() { <-start; results <- read() }()
	}
	close(start)
	success := 0
	for i := 0; i < count; i++ {
		switch status := <-results; status {
		case 200:
			success++
		case 503:
		default:
			t.Errorf("unexpected concurrent result %d", status)
		}
	}
	if success == 0 || read() != 200 {
		t.Fatal("no successful read under or after pressure")
	}
	t.Logf("manifest matched before and after pressure, %d exact and %d unavailable during burst", success, count-success)
}
