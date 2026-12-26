# Installed local service evidence on OpenBSD 8.0 amd64

Core #42, HLTH-001 through HLTH-007, NATIVE-01, LIMIT-01, PRIV-01 and
RESTART-01. This is an opt-in observation package profile for a disposable
appliance. It leaves existing builds, the commissioned gateway and both v1
service resources unchanged. Cam selected local readiness and 8.0 on 2026-12-26.

## Authority and interpretation

Use the existing scheduler and command runner once at the end of inventory,
inside the fifteen second generation budget, with a one second deadline and
64 combined output bytes. Only the installed observation build selects this
operation. A fixed no-argument unprivileged base-C process takes one bounded
KERN_FILE_BYPID snapshot (8192 records maximum) under the observer identity.
Match a process's kernel text vnode device and inode against the root-owned,
non-writable base executable, and require that same process to hold the
specified socket. Never export the table, names from the host, IDs, addresses
or raw diagnostics. Never connect to a service or read its configuration.
The kernel snapshot is local evidence of a held endpoint. It cannot establish
responsiveness, configured intent, enabled state, delivery, authentication,
correct routing, or a daemon-wide verdict. A stopped process can retain a socket.

| Service | Fixed check ID | Evidence |
|---|---|---|
| dhcpd | dhcpd.udp67-bound | UDP 67, excludes BPF-only operation |
| dhcpleased | dhcpleased.control-bound | /dev/dhcpleased.sock |
| iked | iked.control-bound | /var/run/iked.sock |
| nsd | nsd.tcp53-listening | TCP listener on 53 |
| rad | rad.control-bound | /var/run/rad.sock |
| relayd | relayd.control-bound | /var/run/relayd.sock |
| slaacd | slaacd.control-bound | /dev/slaacd.sock |
| sshd | sshd.tcp22-listening | TCP listener on 22 |
| syslogd | syslogd.log-bound | /dev/log datagram |
| unbound | unbound.tcp53-listening | TCP listener on 53 |
| unwind | unwind.control-bound | /dev/unwind.sock |

Control paths require a local Unix stream with the exact bound name.
Use the release sys/sys/sysctl.h layout and sys/kern/kern_sysctl.c file
enumeration. Incomplete/truncated or failed enumeration fails the entire
sample. Missing trusted executable or no matching text record is unknown.
A matched executable without its listed endpoint is unsatisfied only for
that exact check. No use of process names as authority. Fixed frame
`AXR1` plus eleven ordered bytes (ASCII 1/0/?), then LF. No partial results.

## Public contract and examples

Add authenticated GET /api/v1/observations/current/service-readiness and
arxwallctl operation service-readiness. Use the same generation-only selector,
authorization, errors, section times, retention and cache as service-checks.
Old servers return not_found. No changes to Console or existing JSON.
The response uses the service-checks envelope with version 1,
scope local-kernel-endpoint and exactly eleven ordered checks as above.
For example a complete AXR1???????11?? frame has two satisfied results
(sshd and syslogd), nine unknowns, ready section and count 11.
AXR1???????0??? has only sshd unsatisfied. A timeout with prior facts
retains the earlier array and interval as stale. No facts means missing,
null count and eleven unknowns. Reject any other frame including suffixes.
The ntpd check is independent. No request can trigger either operation.

## Installation and recovery

Add a separate observation variant of the ordinary 8.0 package. Require
authenticated 8.0 private headers and static ABI assertions for the fixed
ADR 0024 exchange. Bind the installed reader to /usr/local/libexec,
dedicated observer UID/GID 32762 with primary group only and dedicated
reader UID/GID 32764 with no groups. Preserve the development 7.9 ABI,
identities and paths in its build. Use locked accounts, root-owned package
files and fixed rc.d startup with no automatic reconnect. Never enable at
package installation. Fail on conflicting identities or existing socket.
Provision on a clean offline guest only, following explicit operator action.
Use a private persistent credential and loopback-only development API.
Boot starts the reader after base ntpd and the observer independently.
Require signed package verification, installed modes, an authenticated
CLI read, refusal controls, a fresh boot epoch and repeat observations
after reboot, unchanged PF and forwarding and a verified sealed base.
The system clears volatile /var/run on boot. Same-boot stale socket cleanup
requires explicit operator reconciliation. No support or release claim.

### Exact installed mapping and wire vectors

The 8.0 build alone compiles the reader peer UID and GID and the Go client
identity and namespace group as 32762. Require real, effective and saved
IDs equal and no groups except the primary. /var/run/arxwall-ntpd-status
is root:32762 mode 0710 and read.sock root:32762 mode 0660. The reader
must drop all groups as before. Require root-owned directories without
writable ancestors and the same no-follow and peer checks as ADR 0024.

[Complete synthetic response vectors](service-readiness-v1.json) use the
management v1 observation, section and error types. Count 11 means eleven
evaluated slots in a complete sample, including unknown slots. No complete
sample means null count and null fact times. The operation returns 200
even for a missing section, 503 pending and 410 expired. Only an optional
canonical generation is accepted. All other selectors return 400.
The ordinary build reports not-collected. An installed build outside the
8.0 amd64 CGo profile reports unsupported. Reject root as permission-denied.
Use the inventory runner's exact error mapping including launch permission
denied, nonzero exit or missing worker as native-error, output overflow as
limit-exceeded, canceled or timeout as applicable. A zero exit with invalid
frame is malformed-output. Never infer a result from diagnostics.
