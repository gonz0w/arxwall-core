// SPDX-License-Identifier: BSD-3-Clause
package inventory

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"time"
)

// EndpointFacts follows the fixed service-readiness v1 order.
type EndpointFacts [11]byte

func ValidEndpoints(f EndpointFacts) bool {
	for _, b := range f {
		if b != '1' && b != '0' && b != '?' {
			return false
		}
	}
	return true
}

func parseEndpoints(data []byte) (EndpointFacts, error) {
	var f EndpointFacts
	if len(data) == 16 && bytes.HasPrefix(data, []byte("AXR1")) && data[15] == '\n' {
		copy(f[:], data[4:15])
		if ValidEndpoints(f) {
			return f, nil
		}
	}
	return EndpointFacts{}, errors.New("invalid endpoint frame")
}

// ReadEndpoints runs only inside the existing scheduler deadline.
func ReadEndpoints(ctx context.Context) Section[EndpointFacts] {
	s := Section[EndpointFacts]{Started: time.Now().UTC(), Status: NotCollected}
	if installedObserver {
		// Earlier inventory reads can consume the entire generation budget.
		// Check it before the release sysctl, not just at worker launch.
		deadline, bounded := ctx.Deadline()
		switch {
		case ctx.Err() != nil:
			s.Status = contextStatus(ctx)
		case bounded && !time.Now().Before(deadline):
			s.Status = Timeout
		default:
			s.Status = nativeProfile()
		}
		if s.Status == Ready {
			release, err := nativeQuery("kern.osrelease")
			switch {
			case err != nil:
				s.Status = NativeError
			case runtime.GOOS != "openbsd" || release != "8.0":
				s.Status = Unsupported
			default:
				r := execute(ctx, command{path: "/usr/local/libexec/arxwall-readiness"}, time.Second, 64)
				s.Status = r.status
				if s.Status == Ready {
					if f, err := parseEndpoints(r.stdout); err == nil {
						s.Facts = &f
					} else {
						s.Status = Malformed
					}
				}
			}
		}
	}
	s.Completed = time.Now().UTC()
	return s
}
