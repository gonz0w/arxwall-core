# OpenBSD 8.0 candidate package

The ordinary Core package installs eight executables. Its guardian requires a
separately qualified commissioning and boot profile before it can manage PF.
The sealed VM workflow is described below. Issue #63 tracks appliance startup.

## Build and inspect a lab candidate

On a fresh OpenBSD 8.0 amd64 builder with authenticated Go 1.27.3 and the
base compiler, run the following as an unprivileged user from the source root.

```sh
make -C packaging/openbsd source-package
sha256 packaging/openbsd/.source-package/arxwall-core-0.0.0.tgz
```

The recipe passes the complete archive filename to stock OpenBSD pkg_create.
It keeps the staging tree, build cache and observed base library versions in
`.source-package`. A second build requires a fresh working directory.
The artifact is unsigned. For an installation test, sign it with the lab
package key and transfer the signed archive to an isolated guest that trusts
that key. With the reviewed source available, run the following on that guest.

```sh
pkg_add ./arxwall-core-0.0.0.tgz
sh packaging/openbsd/check-installed.sh
```

The check reads the expected types, owners, groups and modes from the source
PLIST and runs OpenBSD's package database and checksum checks. Use a clean
guest because pkg_check examines all installed packages. Starting services,
commissioning the gateway and qualifying hardware are separate steps.

## Exact contents and ownership

| Installed path under /usr/local | Mode | Source |
|---|---|---|
| sbin/arxwall-core | root:wheel0555 | cmd/arxwall-core, native CGo enabled |
| bin/arxwallctl | root:wheel0555 | cmd/arxwallctl, native CGo enabled |
| bin/arxwall-console | root:wheel0555 | console/cmd/arxwall-console, unprivileged Go/HTML/CSS/HTMX public-contract client |
| libexec/arxwall-policy-compiler | root:wheel0555 | cmd/arxwall-policy-compiler, fixed no-argv operation |
| libexec/arxwall-lan-verifier | root:wheel0555 | fixed inherited-descriptor independent TLS confirmation leaf; admission remains false |
| libexec/arxwall-guardian | root:wheel0500 | same-process protected V2 boot, retained install owner and fixed Core PLAN/STATUS source |
| libexec/arxwall-policy-boot | root:wheel0500 | actual fixed opener and initial/pending reader |
| libexec/arxwall-commission-initial | root:wheel0500 | actual fixed ABI and initial placement transaction |

The exact PLIST also contains the project license, this package source note and
the [installed foreground Console guide](console-startup.md). Console templates,
CSS, JavaScript and pinned HTMX are embedded in its executable; no CDN or runtime
asset fetch is needed. The public HTMX BSD-0-Clause license and exact asset/source
pin are installed under `share/arxwall/licenses/htmx`. Console’s project license,
including its adapted CSS notice, is installed separately under
`share/arxwall/licenses/console/LICENSE`. The package starts nothing
and creates no Console/Core account, credential or state directory. An operator
may explicitly run the installed Core and Console as an ordinary user on literal
loopback HTTP, using the guide. This read-only development transport does not
inherit the commissioned guardian or LAN verifier authority.
It installs Go `LICENSE`/`PATENTS` under `share/arxwall/licenses/go` and fixed
vendored `golang.org/x/{crypto,net,sys,text}` `LICENSE`/`PATENTS` under their
respective `share/arxwall/licenses/golang.org-x-*` directories, root:wheel0444.
The recipe captures the pinned build tool's `go env GOROOT` once, verifies its
`bin/go` is 1.27.3, uses that executable for all five Go images and copies notices
from that same root. Missing notice files stop packaging; they are never fetched
or silently omitted. The present go.mod declares no external module dependency.
This fixed notice set is not a general dependency-license certification: changed
module/tool inputs and native/base statically linked notices require their own
exact build/distribution review before release.
It contains no `/etc/arxwall` state, verifier, policy, journal, site-specific
network material or historical evidence. Package removal therefore owns no
persistent policy/log directory. Package installation adds no active rc.d
service or late PF/sysctl startup hook. Recovery-first ordering belongs to Arxwall's qualified product
configuration using the external installer's generic operations and cannot be
substituted by a package post-install script.

The prospective installed startup entries share an exclusive lock on
`/etc/arxwall/guardian.lock`. Site provisioning supplies an empty root:wheel
regular file with mode 0600 and one link. Both entries check boot and installed
admission before opening it. The original process keeps the nonblocking lock
until exit and requires both kernel forwarding settings to be off for boot.
The advisory lock serializes these Arxwall entries. Early boot sequencing must
still exclude other PF and forwarding writers.

The eight executables belong to one package. The ordinary guardian and
commissioning entry refuse writable startup. The guardian links the boot and
installation code with the [Core intent channel](../../docs/contracts/observed-compiler-v1.md)
in one process. Its sealed lab variant can take a policy through review, apply,
confirmation and timeout recovery. Production Core startup and confinement,
fresh account placement and physical watchdog qualification remain open.
The boot source now selects enrolled preparation: it reads the fixed protected
administrator verifier along with initial/pending intent and returns no data if
file or store cleanup is uncertain. ARXCI01 remains baseline-only; a missing
verifier cannot become an enrolled boot. This readback neither authenticates an
administrator connection nor proves installed policy/producer lineage.

The boot command's [boot-selected/no-capture installation source](../../docs/milestones/M2/initial-pf-install-source.md)
now loads INITIAL or the first protected job's PREVIOUS/CANDIDATE selection
through complete immutable staging and its original fixed base
`/sbin/pfctl` child, fixed state clear and actual PF ruleset readback. The recipe
links those actual bodies; it does not package or replace stock pfctl. All gates
stay false. The command still refuses forwarding/usable startup and retains
uncertain ownership in the same process; it emits no installed-map receipt.

## Build and library closure

The recipe uses offline modules, two Go build workers and one fresh retained
`.source-package` staging/cache tree; it refuses an existing tree and supplies no
disposal operation. Core/CLI retain CGo; they are not silently built without the
native observation path. The C executables request static base linking. The Go
runtime/compiler can still require the stock base libc/loader even when CGo is
disabled: static flags or a successful cross-build do not prove dependency closure.

Before creating the archive, the recipe inspects the ELF private headers of
every executable in the PLIST. The approved direct shared libraries for this
profile are `libc.so` and `libpthread.so`. A change in that set stops packaging.
For each library the builder must have exactly one regular, non-symlink
`/usr/lib/libNAME.so.major.minor` with numeric versions. The recipe records
these versions in `.source-package/base-libspecs` and passes one `-W` for each
to pkg_create. Keep the generated packing list and `elf-headers` alongside the
build evidence when qualifying the loader and the target platform.

The native builder check selects OpenBSD 8.0 amd64. The
fixed compiler retains `openbsd-7.9-routed-static-publish-v1`. The guardian's six
bounded native source groups now select exact8.0/root/amd64, including install,
watchdog, V1/V2 storage, LAN and both fixed compiler frame versions. This source
closure does not port M1 inventory or qualify the complete package/Core runtime.
Complete native API/header, executable/loader/library/pf.os custody, peer/process/
FD lifecycle, resource/timing and hardware/storage/crash/boot qualification remain
pending. The isolated OpenBSD package build compiled the seven ordinary commands.
The staged Core and CLI returned their usage diagnostics, and inspection of the
ELF headers found libc and libpthread. The ordinary installed guardian, compiler
admission and LAN verifier still require their qualified runtime profile.

## External installer integration ownership

Arxwall owns this package recipe, its appliance profiles, commissioning code,
policy/role/path/service mappings and instructions for using Bootweave. Bootweave
is an external general-purpose installer owning reusable schemas/extensions;
it must not contain Arxwall dispatch or depend on this repository. Product
configuration will consume the generic schema when provided, without inventing
a private installer or generic framework. Another qualified installer can use
the same fixed product interface. Neither direction has a runtime suite dependency.
The actual original installation job still must prove its target/compiler lifetime.

On the stock OpenBSD 8.0 amd64 installer kernel, the commissioning binary can
observe a root descriptor on the fixed private supervisor channel. It checks
the kernel-reported socket creator before and after receipt and compares the
descriptor with its own writable, non-async FFS root. This read-only observation
does not consume commissioning input or publish state. Socket credentials
alone do not authenticate the provisioning issuer. The ordinary package
continues to refuse write admission.

The isolated commissioning build exercises that binding under a one-install
seal. The signing build pins the exact declared request, prepared ARXCI03
frame, and static compiler image into the commissioning executable. The
verified media must also authorize the package that supplies that executable.
The same commissioning process holds the installer grant, checks the sealed
inputs, starts and reaps the confined compiler, and compares its complete
output with the sealed frame. It presents the actual compiler output to the
existing V2 writer and acknowledges setup only after storage and descriptor
retirement succeed. The ordinary source package has no installation seal.

## Recovery-first startup profile

`render-recovery-rc.py` renders the boot script from the exact OpenBSD 8.0 amd64
base-set `/etc/rc` and refuses unfamiliar inputs. The managed script enables a
block-all PF policy before ordinary networking. It cleans `/var/run` before
starting the fixed guardian, then waits for readiness on the child's private
pipe. The same guardian retains the recovered PF and store ownership while
ordinary startup continues with the stock PF loaders disabled. Refusal or EOF
stops ordinary startup. A ready message permits stock startup to proceed and
conveys no forwarding or writable admission to other processes.

The renderer writes only to stdout. The installer must authenticate the boot
script and its guardian before placing them on the target. The unqualified
guardian continues to refuse during boot. This profile has no upgrade path.

The sealed recovery build is scoped to the first boot of a commissioned lab
image. Its native build pins the exact startup script, enrollment and initial
selector. The guardian claims its own lock while forwarding is disabled. It
checks the readiness pipe, idle native watchdog, empty PF state table, and
the single startup block rule before selecting the commissioned policy. It
publishes the ordinary V2 boot checkpoint and keeps the original owner alive.
This build has no management listener. The next boot cannot reuse the initial
selector seal after a successful checkpoint publication.

The isolated runtime build starts the intent listener from that same recovery
owner. The build seals the compiler, verifier, and guest-only TLS material.
The native guardian checks the seals before serving requests and at child
handoff. It also checks the idle watchdog on the lab's qualified virtual IPMI
device. The independent TLS leaf uses only its four inherited descriptors.
The ordinary package and ordinary verifier build retain their refusal gates.

## Fixed commissioning ABI

`arxwall-policy-compiler` keeps its existing no-argv `ARXCQ01` request and `ARXCB01`
reply. The original sole target/compiler owner must own trusted source inputs,
the actual fixed compiler child, complete readback, successful Wait and cleanup.
It then binds the explicit per-instance lineage to that exact baseline and feeds
the fixed no-argv `/usr/local/libexec/arxwall-commission-initial` entry:

1. Eight bytes `ARXCI01` plus LF.
2. Four nonzero32-byte identities, in order: epoch, commissioning event, request,
   initial commit. These are explicit per-instance inputs, never generated here.
3. The complete existing `ARXCB01` baseline frame, followed by EOF. Existing
   policy/facts/PF/review caps are unchanged; trailing bytes or another frame refuse.

No argv/environment path, FD selector, uploaded authority record, operation,
credential or verifier exists in the frozen version1 ABI. The C entry derives the actual
sequence-zero self-root `ARXCF01` record from that baseline and calls the existing
exclusive durable initial-placement body. Source API/exit0 means only
`INITIAL_STORAGE_PREPARED`; it cannot mean commissioned, active, installed PF or
forwarding permitted. Exit78 is a fixed refusal without submitted-data output.

The [verifier-only enrollment increment](../../docs/milestones/M2/administrator-enrollment-source.md)
adds explicit `ARXCI02`: the same four lineage fields, then32 verifier bytes,
then the same baseline/EOF (168-byte prefix). The entry derives a fixed104-byte
`ARXAV01` record and completes baseline/verifier file+directory durability before
authority. Version1 is unchanged and remains baseline-only. Both use the same
installed command/body; no secret, new actor/account, path selector or runtime
authentication capability is introduced. Arxwall's own installer profile must
explicitly select the new version before claiming verifier enrollment; the
existing version1 handoff stays frozen. Bootweave only interprets generic configuration.

The [fresh V2 storage source](../../docs/milestones/M2/guardian-v2-commission-source.md)
adds explicit `ARXCI03` in the same fixed executable: instance32, then the exact
four02 lineage fields and verifier32, followed by the existing compiler frame and
EOF (200-byte prefix).01/02 still select their original V1 placement; no automatic
migration is attempted.03 derives the frozen V2 enrollment, exact PF input and
initial boot checkpoint, placing `current.record` last after readback/durability.
Its initial outer epoch is the explicit initial self-root epoch, DATA only; it
does not mint a runtime boot authority. The main retains the concrete V2 owner
if descriptor/scan retirement is unknown. All target/compiler and native gates
remain closed. `InitialV2CommissionBytes` exports03 without generating identities
or operator secrets. The actual offline target owner must explicitly select it.

The original target/compiler gate is checked before stdin, allocation, hashes or
paths and has no positive production provider. The input is data, not authority.
The same never-started installer target must retain exclusive custody through
durability/readback and once-only handoff; path/FD/empty state, a valid frame or
matching digest cannot replace that proof. Arxwall owns its configuration of the
generic installation job. The entry does not launch a replacement compiler, create a target,
configure security, install PF, arm a watchdog or enable a service.

Native input bounds/ownership, compiled-asset provenance, installed-map/producer
lineage,8.0 resource/storage/crash/boot and direct-LAN verifier acceptance remain
required. The old broader Go run's descendant state remains UNKNOWN; this source
work does not qualify retirement or authorize another campaign. PF #97 stays deferred.

## Earlier host-side source checks

The retained pure Go material test passed through the actual fixed compiler.
Both C initial/entry fixtures passed with all stdin/target/hash/durability
boundaries intercepted, including exact independent output, fragmented reads,
truncation/trailing input, invalid lineage/lengths, callback failures and sticky
ownership. Strict host-fallback links of the real guardian, boot and commissioning
commands passed; those executables were never run. These checks do not execute
this native recipe, pkg_create, package installation or OpenBSD8.0 branches, and
cannot qualify libc/loader closure or an installed firewall.

## Provision the planning reader

Only the commissioned package includes this foreground startup mode and
the root-owned, mode 0444 provisioning script. Package installation, normal
boot and the development server never run it. Use a disposable, already
commissioned OpenBSD 8.0 amd64 appliance with the guardian running. Keep
the recovery console available. Stop other users of loopback port 8181.

From the local root console, run the following once with no arguments.

```sh
/bin/ksh /usr/local/share/arxwall/provision-planning.sh
```

The script checks the system, dedicated group, protected directories and
guardian socket. It creates `/etc/arxwall/core` exclusively. Existing
directories, links and partial installations are refused. It generates
independent 32-byte random credentials and a random planning principal.
The credentials remain on this appliance. No bearer appears in command
arguments, environment variables or startup output.

| Under `/etc/arxwall/core` | Ownership and mode | Purpose |
| --- | --- | --- |
| `.` | root:_arxcore 0750 | Group access opens only after provisioning |
| `planning-principal.json` | root:_arxcore 0640 | Read principal and planning verifier |
| `observation.sha256` | root:_arxcore 0640 | Separate observation verifier |
| `clients` | root:wheel 0700 | Local operator custody |
| `clients/management.token` | root:wheel 0600 | Observation client bearer |
| `clients/planning.token` | root:wheel 0600 | Confirmed policy read bearer |

Do not copy these tokens into shell arguments, shared directories or
browser sessions. The server uses only the verifiers. Distribution to
other clients remains outside this candidate. Rotate both credentials
with the reader stopped as described below.

From the local root console, launch the unprivileged foreground process.

```sh
ulimit -c 0
/usr/sbin/chroot -u _arxcore -g _arxcore / /usr/local/sbin/arxwall-core serve-planning
```

This command uses the installed account and group. Its filesystem root
remains `/`. It checks the live guardian before opening `127.0.0.1:8181`.
The planning credential permits only `GET /api/v1/policy-authority`.
The observation credential keeps its existing scope. Neither permits
submitting a plan, authorizing changes or confirming an application.

Stop with Ctrl-C or SIGTERM. Restart with the second command, preserving
the existing credentials. If setup fails, stop and inspect the protected
state locally. Do not loosen permissions or automatically replace existing
credentials. Restore the disposable guest from its known baseline if
provisioning was interrupted. This mode installs no service and makes no
changes to the recovery-first boot sequence.

For the separate opt-in foreground or supervised change relay, follow
[Firewall changes](../../docs/engineering/firewall-changes.md). Stop and
disable the planning reader first. Both roles take the same exclusive lease.

The commissioned package includes inert templates for `arxwall_changes` and
`stage-verifier.sh`. The supervised change service requires the signed
per-target pins, a current verifier certificate and its dedicated issuer
under `/etc/arxwall/confirmation`. Staging never activates a new pair.
Follow the [isolated renewal procedure](../../docs/engineering/firewall-changes.md#stage-a-fresh-lan-identity)
on a disposable clone. The operator still connects separately.

## Supervise the planning reader

This is an opt-in service for the isolated commissioned appliance. Provision
the client pair first and stop any foreground reader. From the local root
console, install the template only if the destination is unused. Keep the
recovery console open.

```sh
test ! -e /etc/rc.d/arxwall_planning && test ! -L /etc/rc.d/arxwall_planning &&
    install -o root -g wheel -m 0555 /usr/local/share/arxwall/arxwall_planning.rc /etc/rc.d/arxwall_planning &&
    rcctl enable arxwall_planning && rcctl start arxwall_planning
rcctl check arxwall_planning
```

The service uses OpenBSD [rc.subr](https://man.openbsd.org/rc.subr.8).
It starts after the early guardian has released boot. The supervisor and
worker both run as `_arxcore`. Only the worker serves requests. It rechecks
the profile and live authority on every start. The service check reports
the supervisor process. Require an authenticated policy read to establish
API readiness. A running supervisor alone may be waiting to retry.

If the worker exits, the supervisor makes up to three replacement attempts
after one, two and four seconds. A run lasting at least one minute resets
the count. On exhaustion inspect the guardian, account, profile and
listener locally before a manual start. Do not repeatedly start a failing
service. Supervisor death stops the worker. There is no automatic restart
of the supervisor itself before the next enabled boot.

To return to manual use, run `rcctl stop arxwall_planning` and
`rcctl disable arxwall_planning`. The operator owns the installed rc.d
copy. Compare it with the packaged template after an upgrade and retire
the copy before removing the package. Credentials are retained.

## Rotate local credentials

Stop the supervised service or foreground reader first. Make sure no older
reader from a previous package is running. From the local root console,
run the following for the supervised service.

```sh
rcctl stop arxwall_planning &&
    /bin/ksh /usr/local/share/arxwall/provision-planning.sh --rotate
```

Proceed only after the script reports success. Both local token files now
contain new bearer values. The principal is unchanged. Have local clients
reopen their token files securely. Start with `rcctl start arxwall_planning`
and check both authenticated reads. A foreground user can run the same
rotation command between foreground sessions. No token is passed as a
command argument. There is no HTTP rotation or automatic reload.

A live reader, unsafe input or incomplete rotation blocks replacement.
If `/etc/arxwall/core/.rotation` remains or the directory is private,
leave it intact. Keep the reader stopped and inspect locally. Restore the
disposable appliance from a known baseline and provision fresh credentials
before use. Never reactivate a potentially compromised old pair.

## Per-install commissioning candidate for the isolated 8.0 amd64 profile

On the offline native builder, an unprivileged account runs
`make commissioned-package PROFILE=/absolute/path/to/profile`. This produces
`.commissioned-package/arxwall-core-0.0.0-commissioned.tgz`. The profile
contains the exact `recovery.rc` from the sealed renderer and six public pin
files, each containing one lowercase SHA-256 digest and a newline.

| Pin file (suffix `.sha256`) | Exact bytes hashed |
| --- | --- |
| ARX_COMMISSION_REQUEST | Declared compiler request |
| ARX_COMMISSION_FRAME | Per-instance ARXCI03 frame and expected compiler output |
| ARX_RECOVERY_ENROLLMENT | Initial V2 enrollment record |
| ARX_RECOVERY_SELECTOR | Initial V2 selector |
| ARX_RUNTIME_CERT | Target LAN confirmation certificate |
| ARX_RUNTIME_KEY | Target LAN confirmation private key |

The builder also hashes the packaged static compiler and sealed verifier. The
setup entry for the installer is `/usr/local/libexec/arxwall-commission-initial`
with no arguments. On the confirmed fresh target it receives the live grant
before invoking its fixed setup script. That script uses a separate read-only
private CD at `cd2c`. Its root is owned by root:wheel with mode 0700 and
contains `request.bin`, `prepared-input`, `confirmation.key` (0400) and
`confirmation.crt` (0444). Keep this CD under the operator’s control. Neither
the private key nor the administrator secret belongs in a published package.

Provisioning requires the pinned stock rc, fresh accounts and an unused
policy directory. Failure may leave a partial installation. Completion requires
an unmount and the original supervisor’s acknowledgement. After boot, admission
walks the retained policy history from the selected tip back to the pinned
initial selector. An ambiguous, missing or stale link stops recovery. This
candidate retains the whole chain within the existing store limits. A full
store refuses additional work. Hardware qualification and a compaction policy
are open. The watchdog initialization applies to the QEMU i440FX/IPMI lab
profile. Test installation and subsequent boots before using any appliance.

For a repeat build on the same isolated builder, `ARXWALL_GO_CACHE` may name
the build account’s own existing Go cache. The package staging tree must be
fresh for each build. The default cache stays inside that staging workspace.

## Static network supervisor

This commissioned-package option is disabled by default. Qualify on an
isolated, console-accessible appliance with forwarding disabled. The
[managed static profile](../../docs/contracts/policy-v1.md#managed-static-gateway)
covers three preassigned interfaces, a separate management port, an
existing IPv4 default route, DHCPv4, local DNS and IPv6 RA. Keep the
original hostname files and default gateway as the boot preimage. Leave
the independent dhcpd, unbound and rad rc services disabled. A valid
Unbound trust anchor must already be provisioned.

Provision offline under root ownership, group wheel and umask 077.

1. Create `/etc/arxwall/network` and `/var/db/arxwall-network` with
   mode 0700. Supply a regular private `leases` file in the latter.
   Create it empty only on a fresh appliance. Preserve it across upgrades.
2. The registry contains only single-link regular files with mode 0600.
   `baseline` holds the lowercase 64-hex policy revision of the original
   confirmed service-free installation. `initial.json` is a managed
   policy describing those exact initial addresses and route. Only this
   pinned baseline may use the initial assignments without services.
3. Register each approved managed policy, including the current and
   recovery policies, under its canonical policy revision followed by
   `.json` (omit the `sha256:` prefix). Use the [policy digest
   rules](../../docs/contracts/policy-v1.md), never a hash of pretty JSON.
   Up to 64 profiles may share a registry. Preserve all three roles,
   connected prefixes, IPv6 assignments, allocation ranges and reservations.
   Keep the registry immutable during operation. Review each policy and
   the management route before provisioning.
4. Install the shipped `share/arxwall/arxwall_network.rc` as
   `/etc/rc.d/arxwall_network` with mode 0555 and enable it in the
   appliance boot configuration. Boot through the sealed recovery entry.
   Never create the runtime directory by hand. The guardian creates it,
   publishes the verified boot selection and retains sole PF ownership.
5. Check the rc service and compare `request` and `ready` in
   `/var/run/arxwall-network`. Check peer traffic independently. On
   disagreement preserve console access and inspect the selected revision,
   registry, addresses, route and service logs. Do not edit readiness
   files or start a second daemon group. Loss of the supervisor itself
   requires recovery-first boot if original child ownership is uncertain.

No WAN DHCP client, VLAN creation, arbitrary static routes, prefix
renumbering, upstream availability or forwarding cutover is qualified by
this profile. See the [isolated procedure](../../docs/milestones/M3/TDD.md#commissioned-static-network-recovery).

## Disposable 8.0 observation variant

The [installed observer design](../../docs/milestones/M1/service-health/installed80.md)
specifies the additional read-only service checks. On a clean unprivileged
builder use the signed OpenBSD 8.0 src.tar.gz release and point NTPD_HEADERS
at its usr.sbin/ntpd directory. Run
`make -C packaging/openbsd observation-package NTPD_HEADERS=/absolute/path/to/usr.sbin/ntpd`.
The recipe checks the three private headers and the installed imsg header.
The output in .observation-package is a separate flavor of the ordinary
package with a static reader, a static fixed endpoint sampler, two inactive
rc.d templates and an explicit lab provisioning script. Do not combine
with ordinary or commissioned installations.

After signing, verifying and installing on a fresh disposable guest with
base ntpd running, run
`sh /usr/local/share/arxwall/provision-observation.sh --disposable-observation`.
This reserves two dedicated locked accounts and creates a private observer
state directory. It enables the clock reader and the loopback development
observer for boot. Start them in order using `rcctl start arxwall_clock`
and `rcctl start arxwall_observe`. As _arxobserve run
`arxwallctl --state-dir /var/db/arxwall-observe service-checks` and
the same command with `service-readiness`. Require fresh facts after reboot.
A missing daemon or failed reader leaves synchronization unknown or stale.
Do not remove a live socket. If setup fails, discard the guest and inspect
the failed stage. This is not a production deployment procedure.

The endpoint worker requires all observer IDs and zero supplementary groups
or only the primary group. Check installation with
`sh packaging/openbsd/check-installed.sh --observation` from the matching
source checkout. For the fixed matching and refusal fixtures compile
`cc -Wall -Wextra -Werror -o /tmp/endpoint-test tools/installed-observation/predicates.c`
in a fresh disposable 8.0 guest and run the resulting test as an unprivileged
user. The general inventory collector and aggregate PF status helper now
admit 8.0 amd64 with CGo alongside 7.9. Installing the observation package
does not start the PF helper. Rule enumeration retains its 7.9 restriction.
Unsupported sections retain their existing status.
