# Installed foreground Console on OpenBSD 8.0

On 2026-11-29 (America/Denver), an isolated OpenBSD 8.0 amd64 builder produced
an ordinary package containing the foreground Core, CLI and Console. A separate
disposable OpenBSD guest installed the lab-signed archive and exercised the
installed programs through real localhost HTTP as an ordinary user. This is
bounded package/client evidence for [#63](https://github.com/gonz0w/arxwall-core/issues/63)
and [#139](https://github.com/gonz0w/arxwall-core/issues/139), not appliance or
release qualification.

## Inputs and custody

The builder used its retained offline Go 1.27.3 and base C compiler. Core source
was `997db71185eec288ade9ba260d318e2b1714b254`; tracked Console source came from
`b8c95fccbb9ad410fbfb3b5fb99cfdd9701b3b91`. After #161 merged, the package branch
fast-forwarded to canonical `3ac916c93440db69cd12e1f746371a6cc4a6721e`; a complete
`git diff` of `console/` against the tested Console source was empty.

Both guests used separate private qcow2 overlays over confirmed halted lab
backings. They had no NIC, VNC or display; observed interfaces were only `lo0`,
`enc0` and `pflog0`. No fresh installation, backing-disk write, host gateway or
production system was involved. The private package signing key stayed inside
the builder; only the public signed archive and independent probe were exported,
with SHA-256 checks before and after transfer.

| Artifact | SHA-256 |
| --- | --- |
| Final signed `arxwall-core-0.0.0.tgz` | `4e048802b90f7103342f441c90accf4a674fdf0c0ee5ed5d1fb08fecc6233128` |
| Installed `arxwall-console` | `55060f9a3df4bf39d41d7b4a574b74684c060962c241d33b64a3c5ce65dc631e` |
| Installed Console license | `4e59967527ed2c9e7e03514a6e902a23ea7fd35560ea401f9dc853da5f8cd488` |
| Installed HTMX license | `d3d2456f76414f2456104660ebd65aff1c04cd7966b942bdabd63f3cdb316a38` |
| Independent native HTTP probe | `9ed29ba0c3013164e687e433babc5a13b8897fc61cdb93ab22f6ffd7cc2994de` |

The complete recipe compiled all eight commands and created the archive. A
subsequent review required the distinct Console license, including its adapted
CSS notice. The final native metadata-only repack installed that notice, updated
the PLIST and package guide, reran the ELF audit and stock `pkg_create`, and
compared all eight executable hashes before and after. Every binary was
unchanged. The final archive was then signed and verified on OpenBSD.
The PLIST-driven ELF audit included Console and retained exactly base libc and
libpthread requirements, emitted as `c.104.0` and `pthread.28.1`.

## Observed results

- Signature verification, stock `pkg_add`, source-PLIST owner/group/type/mode
  inspection and `pkg_check` checksum inspection passed. Both installed licenses
  were byte-identical to their public source files.
- The independent probe ran as UID 1000. It created private Core/Console state,
  started the installed foreground programs and authenticated the installed CLI.
- Console's signed prelogin challenge and separate browser token established a
  session. Overview and full-page System, Networks, Traffic, Access and VPN reads
  succeeded. The token was absent from returned HTML.
- The served HTMX asset matched its pinned SHA-256
  `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`.
  Authenticated HTMX returned only the workspace fragment. Unauthenticated HTMX
  returned 401 with the login redirect; foreign Origin was refused; strict CSP
  remained present. Logout revoked the session. Both owned foreground processes
  exited cleanly after SIGTERM and were reaped by the probe.
- Changing Console's executable mode was rejected. Appending a byte to its
  installed license was detected even though OpenBSD `pkg_check` may exit zero
  on checksum mismatch. Restoring the originals returned the complete audit to
  success. Root Console startup refused with exit 1.
- No `/etc/arxwall` state was created. IPv4/IPv6 forwarding remained zero.
  `/etc/rc` retained SHA-256
  `be46291c25eb182a6a81e2004a468d2303002668caf74d316af87ffa1b76040c`;
  the `pfctl -sr` output retained SHA-256
  `dbe3b274e68f67fd68ec29aa6ad49b0de44f5e6646dedc3b24517da5ba945fec`.

## Commissioned flavor construction

The same private builder also completed `make commissioned-package` with the
retained public #160 test profile: six digest pins and the exact `recovery.rc`.
The unsigned construction archive SHA-256 is
`abc76ac82c08a51494baa3aaa0ce0ed3f2ba7b835f18a37c5f3ea6a7b5403190`.
Native package-source hashes remained identical to the reviewed metadata-repack
inputs. The archive contained exactly the 28 public files in the combined
ordinary/commissioned PLIST plus `+CONTENTS` and `+DESC`, with no extra payload.
Its ELF audit retained `c.104.0` and `pthread.28.1`.

Core, CLI, Console, installed startup guide, both added licenses and the HTMX pin
were byte-identical between staged flavors. Inspection of the archive's exact
Console/help/license/pin and commissioned members matched their staged bytes.
The `ARX_RUNTIME_KEY.sha256` member is a public digest; no private key was read
or exported. This reused profile is a construction fixture, not a new per-instance
commissioning grant. No commissioned archive was installed or executed, and
#160's earlier end-to-end results were not repeated or extended.

One serial checkpoint timed out because an unterminated archive progress line
joined the shell prompt; subsequent reads used an explicit newline marker.
The first archive-inspection probe used an incompatible tar stdout option and
refused file creation in the unwritable build home. Extraction of only the
named public members into a fresh build-owned inspection directory then passed.
The constructor itself exited zero. Both failed observations are retained with
the successful construction and public-payload logs. The owned builder was shut
down after inspection; the ordinary recipient remained shut down.

## Corrections and limits

A provisional pre-#161 build compiled the images but `pkg_create` rejected
repeated HTMX directory entries. The corrected PLIST and the portable manifest
regression cover that failure. The first independent probe build compiled but
could not copy its output into root-owned `/home`; rebuilding into the build
account's own directory passed. These failed attempts are retained separately
from the successful final package and runtime checks. Stock `pkg_add` attempted
its configured repository lookup; the disconnected guest could not resolve it,
and installed the explicitly supplied signed local archive successfully.

This run did not exercise a browser engine, accessibility interaction, a new
commissioned installation, privileged observation, public HTTPS, guardian/LAN
verifier authority, hardware or forwarding traffic. OpenBSD 8.0 inventory and
whole-appliance qualification remain separate. The Console remains an explicit
read-only loopback development client; package installation enables no service.
The [installed startup guide](../../../packaging/openbsd/console-startup.md)
records the operator flow and recovery.

Local source checks passed: `make check lint secrets`, the package-manifest
regression and the existing HTMX pin/license test. Full combined repository and
separate review gates remain owned by the integrating change.

Compact command logs, source manifests and the independent probe are retained
under the run-owned `m2-openbsd80-lab/merge-console-batch/package/` outside Git.
The initial source manifest SHA-256 is
`d728623c3831dc08954261983b10a55c91f7727f9dc266d88dee08e9d85b37e2`;
the metadata-repack manifest is
`5abe1717dde8f06a1101465f88ce219d756b1efefd09f8bf82c240777db9a6e1`.
