// SPDX-License-Identifier: BSD-3-Clause

// Package inventory collects a fixed subset of unprivileged OpenBSD facts.
// These internal types are not the public management wire contract.
package inventory

import (
	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
	"time"
)

type Status string

const (
	Ready            Status = "ready"
	Unsupported      Status = "unsupported"
	PermissionDenied Status = "permission-denied"
	Timeout          Status = "timeout"
	Malformed        Status = "malformed-output"
	LimitExceeded    Status = "limit-exceeded"
	NativeError      Status = "native-error"
	Canceled         Status = "canceled"
	NotCollected     Status = "not-collected"
)

const (
	maxOutput     = 4 << 20
	maxLine       = 4096
	maxLines      = 16384
	maxInterfaces = 128
	maxAddresses  = 1024
	maxRoutes     = 4096
)

// Section has facts only on success. Reads have separate time intervals and do
// not constitute an atomic kernel snapshot. Raw utility diagnostics are omitted.
type Section[T any] struct {
	Status    Status
	Started   time.Time
	Completed time.Time
	Facts     *T
}

type OS struct{ Name, Release, Architecture string }
type Address struct {
	IP           string
	PrefixLength uint8
}
type Interface struct {
	Name          string
	Index         uint32
	Flags         uint32
	MTU           *uint32
	RoutingDomain uint32
	Addresses     []Address
}
type Counter struct {
	Name                     string
	MTU                      uint32
	ReceivedBytes, SentBytes uint64
}
type PFStatus struct {
	Enabled    bool
	StateCount uint64
}
type Route struct {
	Destination      string // Canonical CIDR, with any IPv6 zone retained separately.
	DestinationZone  string
	Gateway          string // Numeric IP, link-layer address, or link# index; never DNS.
	Flags            string
	References, Uses uint64
	MTU              *uint32
	MTULocked        *bool // A printed L establishes locking; absence is unknown.
	Priority         uint8
	Interface        string
}

// Service counts accounting names, not authenticated daemon identities or health.
type Service struct {
	Name                                                 string
	ObservedProcesses, StoppedProcesses, ZombieProcesses uint32
}

// ServiceCheck is only the daemon-reported synchronization predicate.
type ServiceCheck struct{ Synchronized bool }

type Snapshot struct {
	Endpoints     Section[EndpointFacts]
	ServiceChecks Section[ServiceCheck]
	OS            Section[OS]
	Interfaces    Section[[]Interface]
	Counters      Section[[]Counter]
	IPv4Routes    Section[[]Route]
	IPv6Routes    Section[[]Route]
	Services      Section[[]Service]
	PF            Section[PFStatus]        // Populated only by the scheduler's helper client.
	PFRules       Section[openbsd.PFRules] // Populated only by the scheduler.
	RoutingTable  uint32                   // This increment reads table zero only.
}
