// SPDX-License-Identifier: BSD-3-Clause
package readcheck

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var pfMalformedModes = []string{
	"malformed-unknown-field", "malformed-duplicate", "malformed-operation",
	"malformed-trailing", "malformed-oversized", "malformed-version",
	"malformed-version-type", "malformed-operation-type", "malformed-utf8",
	"malformed-truncated", "malformed-empty-object", "malformed-array",
}

// Fixed vectors only: no user-supplied packet, operation, argv or native path.
func pfMalformedPacket(mode string) []byte {
	switch mode {
	case "malformed-unknown-field":
		return []byte(`{"version":1,"operation":"pf-status","path":"/dev/pf"}`)
	case "malformed-duplicate":
		return []byte(`{"version":1,"version":1,"operation":"pf-status"}`)
	case "malformed-operation":
		return []byte(`{"version":1,"operation":"pfctl -d"}`)
	case "malformed-trailing":
		return []byte(`{"version":1,"operation":"pf-status"}{}`)
	case "malformed-oversized":
		return []byte(strings.Repeat("x", 1024))
	case "malformed-version":
		return []byte(`{"version":2,"operation":"pf-status"}`)
	case "malformed-version-type":
		return []byte(`{"version":"1","operation":"pf-status"}`)
	case "malformed-operation-type":
		return []byte(`{"version":1,"operation":null}`)
	case "malformed-utf8":
		return append([]byte(`{"version":1,"operation":"pf-status`), 0xff, '"', '}')
	case "malformed-truncated":
		return []byte(`{"version":1,"operation":"pf-status"`)
	case "malformed-empty-object":
		return []byte(`{}`)
	case "malformed-array":
		return []byte(`[{"version":1,"operation":"pf-status"}]`)
	}
	return nil
}

func pfMalformedAuthority(ids [4]int, groups []int) bool {
	return ids == [4]int{32767, 32767, 32767, 32767} && len(groups) == 0
}

func pfMalformedRequest(path, mode string) error {
	groups, e := syscall.Getgroups()
	ids := [4]int{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()}
	packet := pfMalformedPacket(mode)
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || e != nil || !pfMalformedAuthority(ids, groups) || packet == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return pfPeerStage("authority")
	}
	return pfDeniedExchange(path, packet, "invalid-request")
}

func pfNoFactDenial(data []byte, elapsed time.Duration, status string) bool {
	if status != "unauthorized" && status != "invalid-request" {
		return false
	}
	return elapsed >= 0 && elapsed < 2*time.Second && len(data) <= 256 &&
		strings.Trim(string(data), " \t\r\n") == `{"version":1,"status":"`+status+`"}`
}
