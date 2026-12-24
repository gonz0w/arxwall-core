# Edit firewall rules offline

Use `arxwallctl draft` to prepare and compare local access rules before
requesting a live plan. This workflow reads standard input and writes standard
output. It uses no credentials, reads no running configuration and cannot
change PF. It accepts the [policy v1 model](../contracts/policy-v1.md) for
`openbsd-7.9-routed-static-v1`. The commissioned 8.0 package has separate
qualification requirements.

## Try a change

Start at the repository root with the pinned Go tools installed. Use a fresh
directory for output. Redirecting to the input file can erase it before the
program starts. The included examples use documentation addresses.

```sh
umask 077
work=$(mktemp -d) || exit 1
sh tools/go.sh build -trimpath -o "$work/arxwallctl" ./cmd/arxwallctl
ctl="$work/arxwallctl"
base=cmd/arxwallctl/testdata/lan-dmz.json
rule=cmd/arxwallctl/testdata/allow-web.json
"$ctl" draft --help
"$ctl" draft list < "$base"
cat "$base" "$rule" | "$ctl" draft add before deny-web > "$work/proposed.json"
"$ctl" draft list < "$work/proposed.json"
cat "$base" "$work/proposed.json" | "$ctl" draft review
```

The original policy denies HTTPS from LAN to a DMZ host. The proposed
policy places `allow-web` first, for one client at `192.0.2.25`. Look for
`Added rule allow-web` and `Moved rule deny-web from position 1 to 2`.
The review reports both policy revisions. It shows the requested order and
fields. Existing connections, effective exposure, current gateway settings
and management reachability remain unknown.

Try disabling the exception while keeping its place.

```sh
"$ctl" draft disable allow-web < "$work/proposed.json" > "$work/disabled.json"
cat "$work/proposed.json" "$work/disabled.json" | "$ctl" draft review
```

Expect `Changed rule allow-web`, with enabled and disabled snapshots at
position 1. Discard the new file to abandon any draft change. The original
and the running firewall remain untouched.

## Which rule wins?

Use the same `ctl`, `base` and `work` from the first walkthrough. Ask whether
the LAN client at `192.0.2.25` can start a new TCP connection to the DMZ
web server on port 443 under each draft. Supply three JSON objects in order.
Start with the policy, then the declared network facts, then one flow.

```sh
facts=cmd/arxwallctl/testdata/lan-dmz-network.json
flow=cmd/arxwallctl/testdata/lan-dmz-flow.json
cat "$base" "$facts" "$flow" | "$ctl" draft access
cat "$work/proposed.json" "$facts" "$flow" | "$ctl" draft access
cat "$work/disabled.json" "$facts" "$flow" | "$ctl" draft access
```

| Draft | Expected decision | Reason |
| --- | --- | --- |
| Original | DENY by rule 1 deny-web | The broader denial matches |
| Proposed | ALLOW by rule 1 allow-web | The exception matches first, so rule 2 is skipped for this client |
| Disabled exception | DENY by rule 2 deny-web | Disabled rules retain their positions and grant no access |

A later match can still decide other flows. Move the exception below the
denial and check the same flow again.

```sh
"$ctl" draft move allow-web last < "$work/proposed.json" > "$work/reordered.json"
cat "$work/reordered.json" "$facts" "$flow" | "$ctl" draft access
```

Expect `DENY by rule 1 deny-web` and a later match for `allow-web`. The
policy revision changes while the facts revision stays the same. If no
enabled rule matches a valid routed request, expect `DENY by default`.
Both allow and deny are successful analyses and return exit 0.

### Describe one fresh flow

The [example flow](../../cmd/arxwallctl/testdata/lan-dmz-flow.json) uses
zone IDs, canonical numeric addresses of the same family and a destination port.

```json
{
  "from": "lan", "source": "192.0.2.25",
  "to": "dmz", "destination": "198.51.100.20",
  "protocol": "tcp", "port": 443
}
```

Use `tcp` for a new connection or `udp` for a new datagram with a port
from 1 to 65535. For an ICMP echo request, use `"protocol": "echo"` and
omit `port`. The address family selects IPv4 type 8 or IPv6 type 128, code 0.

Use the **translated** target zone, address and port for a port forward.
Review the original mapping and restrictions separately with `draft exposure`.
Use the original source address. The report shows source NAT only if the
winning allow translates this source. Existing sessions, replies, required
control traffic, gateway management and real Internet reachability are
outside the analysis.

If the result is `Access unavailable`, exit 1, there is no decision.
Check both zone IDs, address families, longest matching routes and excluded
addresses. For example, replacing the DMZ server with the gateway's
`198.51.100.1` is outside routed rule analysis. Check the entire policy and
facts if the compiler refuses the preview, including unrelated mappings
and listeners. Discard incomplete output if writing the report fails.

## Check a port forward

Use the same `ctl` from the walkthrough. This second example supplies a
policy and a [declared network](../milestones/M2/publication-preview.md).
Neither document comes from a live gateway.

```sh
published=cmd/arxwallctl/testdata/published-web.json
network=cmd/arxwallctl/testdata/declared-network.json
cat "$published" "$network" | "$ctl" draft exposure
```

Expect one static IPv4 port forward.

```text
public-web  tcp wan 198.51.100.1:8443 -> lan 192.0.2.20:443
    Allow rule published-web
    Sources after exclusions [203.0.113.0/25]
```

The draft asks for two source ranges. The declared protected prefixes
exclude `203.0.113.128/25`, leaving just the range shown. The linked allow
also applies to traffic routed directly to the target. Compare both the
policy and facts revisions when reviewing a change. Check the limitations
printed below the mappings.

To try a conflict, declare a local listener on the same address and port
in a copy of the example.

```sh
sed 's/"listeners": \[\]/"listeners": [{"address":"198.51.100.1","protocol":"tcp","port":8443}]/' \
  "$network" > "$work/conflict.json"
cat "$published" "$work/conflict.json" | "$ctl" draft exposure
```

Expect exit 1, `Exposure unavailable` on standard error and no report.
Check address ownership, routes, protected prefixes, listener inventory
and earlier matching rules before retrying. The compiler can refuse several
conditions for the same reason. Never interpret refusal as zero forwards.

A successful count of zero covers only declared static IPv4 port forwards.
Outbound source NAT adds no forward. Directly routed access, IPv6 access,
actual listeners, established sessions and Internet reachability require
separate review.

## Command reference

Each invocation starts with `arxwallctl draft`. Supply the base policy first
on standard input. Concatenate any additional JSON objects in the order
shown below. Policy and rule documents are limited to 256 KiB each.
One document gets 256 KiB total. Editing or reviewing with two documents
gets 512 KiB total including whitespace.

For `exposure` and `access`, allow 256 KiB for policy, 64 KiB for network
facts and, for `access` only, 1 KiB for the flow. Whitespace between
documents counts toward the preceding document. Trailing whitespace
counts toward the last document.

| Operation | Additional input | Result |
| --- | --- | --- |
| `list` | None | Revision and all access rules in first-match order |
| `add [before ID]` | Full rule | Insert at the requested position or append |
| `replace ID` | Full rule | Keep the ID and position while replacing fields |
| `move ID before OTHER` | None | Place the rule immediately before another ID |
| `move ID last` | None | Place the rule at the end |
| `enable ID` or `disable ID` | None | Change the enabled flag in place |
| `remove ID` | None | Delete that rule |
| `review` | Proposed policy | Compare revisions, ordered rules, zones, services, translations and management path |
| `exposure` | Declared network facts | Show IPv4 port forwards with linked rules and source restrictions |
| `access` | Declared network facts, then one flow | Explain first match or default deny for a fresh routed request |

Use the stable ID, never a displayed position. Positions count from one.
First-match order matters for enabled rules. An earlier denial can shadow
a later exception. Verify service IDs against the policy's service definitions.
The review includes changes to definitions even when rule text stays the same.

Successful edits output one canonical policy suitable as input to the next
command. Keep policy files and review output private. Every edit revalidates
the entire result. Unknown IDs, broken references, invalid service or address
combinations and attempts to disable or remove a publication's authorization
are refused. A rule-only edit cannot silently remove a translation.

Exit 2 indicates invalid arguments. Exit 1 indicates invalid input, a refused
edit or failed output. Discard the destination after any error. Reread the
original with `draft list`, check the [rule format](../contracts/policy-v1.md)
and retry with a new output file. A valid draft still requires independent
planning, review, authorization, recovery and explicit confirmation before
any future live change.

## OpenBSD test evidence

On 2026-12-13, `make native-startup` passed all four suites in an isolated
OpenBSD 7.9 amd64 guest with Go 1.27.1 and VNC disabled. The clean source was
`fb572476604056b4173e44d33c37a274ef1945a2`. All 166 recorded source hashes
matched the signed commit. The guest's `arxwallctl` SHA-256 was
`dffa69df98b830781ae99ad328918219135e3a7584e56b83978c78ca2ba767a1`.

Before Core initialization, the unprivileged CLI added and listed a synthetic
denial, disabled it, compared the policies and refused a duplicate ID without
policy output. All 11 native composition checks passed. The observation
snapshot stayed unchanged and the harness verified guest teardown and the
original baseline. This test covers local editing only. It gives no evidence
of packet handling, installed 8.0 behavior or recovery from a live change.

The follow-up on the same guest profile used signed implementation
`29709dafd120e745c885a471628e86398b593961`. All 167 recorded input hashes
matched. The guest CLI SHA-256 was
`dc3504afef0f53d11b5a1722eb0cfb5927ba049a8eb1ebcc8b54f15a7fda088a`.
All four suites passed again, including 12 composition checks. The new
unprivileged check verified a translated port and surviving source range
before startup, then refused a conflicting declared listener with no report.
The observation snapshot and original baseline stayed unchanged and the
guest was torn down. The same qualification limits apply.

On 2026-12-13, `make native-startup` also passed all four suites for
effective access on isolated OpenBSD 7.9 amd64 with Go 1.27.1 and VNC off.
All 169 recorded input hashes matched the clean signed implementation
`375e0b4c7d546ac456d07edb6123fc1042ba260e`. The guest CLI SHA-256 was
`a039283447bb80653f3ee52527faa76de0cb0b2d47da730975a1674d6c6b528f`.
All 13 composition checks passed. Before Core initialization the unprivileged
CLI reported the winning exception and later denial, distinguished explicit
from default denial and refused a protected transit source without a verdict.
The observation snapshot and original baseline were unchanged after teardown.
These are CLI results on synthetic inputs. Live traffic and installed 8.0
qualification remain separate.
