# OpenBSD8.0 package source

Tracks Core #45/#47/#63. The unexecuted native `source-package` recipe creates
`arxwall-core-0.0.0.tgz` with stock
[pkg_create](https://man.openbsd.org/OpenBSD-8.0/pkg_create.1). It requires one
fresh unprivileged OpenBSD8.0/amd64 builder, already authenticated Go1.27.3/base
compiler inputs. There is no fetch, installer,
root hook, account/key generation, service enablement or cleanup target. The
default target refuses a qualified-release build. Do not run the recipe under
current native holds; it has not produced a package or qualified native build.

The eventual authorized native invocation from the repository root is
`make -C packaging/openbsd source-package`. Its sole artifact is retained at
`packaging/openbsd/.source-package/arxwall-core-0.0.0.tgz`; staging, cache and
the observed base-libspec stay in that same fresh tree for inspection.

The initial recipe architecture is amd64, matching the current native C source
branches. This is not an amd64-only product promise. Additional architecture,
board/firmware/media and hardware profiles need their own complete qualification.

## Exact contents and ownership

| Installed path under /usr/local | Mode | Source |
|---|---|---|
| sbin/arxwall-core | root:wheel0555 | cmd/arxwall-core, native CGo enabled |
| bin/arxwallctl | root:wheel0555 | cmd/arxwallctl, native CGo enabled |
| libexec/arxwall-policy-compiler | root:wheel0555 | cmd/arxwall-policy-compiler, fixed no-argv operation |
| libexec/arxwall-lan-verifier | root:wheel0555 | fixed inherited-descriptor independent TLS confirmation leaf; admission remains false |
| libexec/arxwall-guardian | root:wheel0500 | same-process protected V2 boot, retained install owner and fixed Core PLAN/STATUS source |
| libexec/arxwall-policy-boot | root:wheel0500 | actual fixed opener and initial/pending reader |
| libexec/arxwall-commission-initial | root:wheel0500 | actual fixed ABI and initial placement transaction |

The exact PLIST also contains the project license and this package source note.
It installs Go `LICENSE`/`PATENTS` under `share/arxwall/licenses/go` and fixed
vendored `golang.org/x/{crypto,net,sys,text}` `LICENSE`/`PATENTS` under their
respective `share/arxwall/licenses/golang.org-x-*` directories, root:wheel0444.
The recipe captures the pinned build tool's `go env GOROOT` once, verifies its
`bin/go` is1.27.3, uses that executable for all three Go images and copies notices
from that same root. Missing notice files stop packaging; they are never fetched
or silently omitted. The present go.mod declares no external module dependency.
This fixed notice set is not a general dependency-license certification: changed
module/tool inputs and native/base statically linked notices require their own
exact build/distribution review before release.
It contains no `/etc/arxwall` state, verifier, policy, journal, site-specific
network material or historical evidence. Package removal therefore owns no
persistent policy/log directory. There is no rc.d or late PF/sysctl startup hook:
actual early-boot/recovery-first ordering belongs to Arxwall's qualified product
configuration using the external installer's generic operations and cannot be
substituted by a package post-install script.

The prospective installed startup entries share an exclusive lock on
`/etc/arxwall/guardian.lock`. Site provisioning supplies an empty root:wheel
regular file with mode 0600 and one link. Both entries check boot and installed
admission before opening it. The original process keeps the nonblocking lock
until exit and requires both kernel forwarding settings to be off for boot.
The advisory lock serializes these Arxwall entries. Early boot sequencing must
still exclude other PF and forwarding writers.

The six source executables are one product package, not separately activated
services. The three installed/commissioning admission functions remain constant
refusals. Existing development Core/CLI behavior is not an installed firewall.
The guardian recipe now links the actual boot/install closure and the
[bounded Core intent channel](../../docs/contracts/observed-compiler-v1.md)
in one process. It retains the original map, store, material and child histories;
it does not release and import a serialized boot result. The separate fixed Unix
endpoint accepts PLAN/STATUS DATA only and always reports activation unavailable.
The actual listener source now prepares only its fixed volatile runtime parent
when absent, preserving foreign/partial state and known original descriptor
history. Its intercepted source expectations remain unrun. Actual production
Core startup/confinement and fresh `_arxcore` account placement remain source
gaps. No preapply/arming dispatcher,
qualified hardware period or compiler/kernel-facts provider is supplied here.
These new sources have not been built, tested or checked. Earlier host build and
fixture receipts remain historical development evidence, not OpenBSD acceptance.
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

No SONAME versions are guessed. After the native8.0 guard, the recipe requires
exactly one regular, non-symlink `/usr/lib/libc.so.*` and derives `c.major.minor`
from its literal numeric basename for pkg_create `-W`. Missing, malformed or
ambiguous candidates refuse; no `-W c` ports-style abbreviation is passed. This
is a base-system library requirement, not a new package dependency. It is an
observed build input, not authentication or a claim that libc is the entire closure.
Complete ELF/libc/loader closure and the generated `+CONTENTS`/`@wantlib` entries
must be independently verified on the exact authenticated native tool/base image.
Additional required libraries or mismatches fail qualification; there is no claim
that supplying a list proves it complete. No `-P` package dependency is invented.
The artifact still needs source/build provenance, authentication and complete
native install/start/use/restart acceptance before appliance use.

The recipe's OpenBSD8.0 builder check is prospective packaging source only. The
fixed compiler retains `openbsd-7.9-routed-static-publish-v1`. The guardian's six
bounded native source groups now select exact8.0/root/amd64, including install,
watchdog, V1/V2 storage, LAN and both fixed compiler frame versions. This source
closure does not port M1 inventory or qualify the complete package/Core runtime.
Complete native API/header, executable/loader/library/pf.os custody, peer/process/
FD lifecycle, resource/timing and hardware/storage/crash/boot qualification remain
pending. These sources and fixtures are uncompiled/unrun, with no integrated
native fixture runner. Do not promote the package by changing profile labels or
accepting a build; installed and compiler/LAN admission gates remain false.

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

## Focused source results

The retained pure Go material test passed through the actual fixed compiler.
Both C initial/entry fixtures passed with all stdin/target/hash/durability
boundaries intercepted, including exact independent output, fragmented reads,
truncation/trailing input, invalid lineage/lengths, callback failures and sticky
ownership. Strict host-fallback links of the real guardian, boot and commissioning
commands passed; those executables were never run. These checks do not execute
this native recipe, pkg_create, package installation or OpenBSD8.0 branches, and
cannot qualify libc/loader closure or an installed firewall.
