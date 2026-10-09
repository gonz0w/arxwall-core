# Bounded counter history cache

Status: Proposed implementation candidate. Date: 2026-10-09.
Related: [M1 engineering](../milestones/M1/EDD.md),
[history Test Design](../milestones/M1/history-TDD.md).

The existing serialized collector publishes one immutable traffic frame per
generation. This increment provides an internal cached history read. The public
management schema, CLI and Console charts remain subsequent work; management's
`implemented.counter_history` stays false. No native operation runs on a history
read and no second collector, runtime dependency or mutation is introduced.

Store a shared journal of at most 367 frames, each with at most 128 interface
entries. This keeps each of the eight retained generations' last 360 frames
available without storing eight copies of every interface's hour. Reads select
an exact retained generation or current, clip to at most 360 frames and an
inclusive hour ending at that generation's completion, and return owned scalar
copies. Later publications never enter an older generation's history. Expired
and previous-process IDs return the existing expired error with no fallback.
Restart begins pending with no history. Names not observed in the selected
window return a distinct absence error; they are not invented by failed reads.

A point records the native counter and interface attempt statuses and separate
read intervals. Only the latest successful counter attempt contributes exact
unsigned 64-bit totals. Retained stale counter facts are never new samples. A
failed counter read gives null totals; successful counters with unavailable or
inconsistent identity can retain raw totals but have no delta. Missing samples
after first observation are explicit gaps. There is no persistent name registry
to grow across interface churn. If the union of successful interface and counter
names exceeds 128, refuse that frame with limit-exceeded gap statuses. Duplicate,
invalid UTF-8, empty or control-containing names reject the affected section for
history continuity; this does not relabel the underlying inventory section.

Identity clues are name, positive index, known nonzero matching MTU, routing
domain and flags. Addresses do not participate in counter continuity. Compare
all flags conservatively; no assumption about a specific native flag value is
introduced here. Disappearance, unavailable identity, an observed change or a
failed counter attempt breaks the line. The next valid point establishes a new
baseline. A decrease of either total records a counter-reset gap, with current
raw totals retained; subsequent valid differences can resume.

For consecutive eligible points, require nonoverlapping counter read intervals
and completion separation greater than zero and at most thirty seconds. Derive
exact unsigned received/sent differences and elapsed nanoseconds. Genuine zero
differences remain valid. Never multiply a counter into a floating-point rate or
use generation/interface intervals as counter timing. A returned window's first
point has no delta, and no delta crosses a frame excluded by clipping. Consumers
can estimate bytes per second from these exact values in a later contract.

These clues cannot prove kernel interface lifetime: an unobserved recreation
that reuses every clue and has nondecreasing totals may be indistinguishable.
Native inventories are not atomic. Native counter timestamps currently use wall
time; backward, overlapping, nonpositive and long intervals break continuity,
but a small undetected clock adjustment can distort a later rate estimate. Clock
jumps can shorten the hour window, and future-dated frames are excluded. This
component promises conservative observed continuity, not physical timing or
interface lifetime certainty.

Bounded storage is an implementation property, not proof of M1's combined
128 MiB RSS, CPU or page-latency targets. Qualify the exact clean signed candidate
using host race/fuzz and the synthetic observation suite executed as nobody on
disposable OpenBSD. Capture the complete transitive source closure, required
tests and no-change/teardown receipts. Real collector/history/public consumer
composition, independent forwarding and full M1 acceptance remain open.
