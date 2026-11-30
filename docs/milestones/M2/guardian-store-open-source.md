# Fixed recovery-store opening: connected source slice

Status: source implementation in progress, qualification absent. This connects
pending-job recovery to one private path in the adopted watchdog/recovery-first
boot architecture. Installed boot and guardian admission remain refusal-only.

## Fixed namespace and ownership

Read only `/etc/arxwall/policy-state`: `/`, `etc` and `arxwall` are root:wheel
0755 directories; `policy-state` is root:wheel0700. All must be on the same
qualified root filesystem (matching device identity), with positive link count
and valid nanosecond metadata. No path, component, descriptor or flag comes from
Core, a client, environment or argv. No create, write, rename, lock, mount,
provisioning or forwarding operation exists in this slice. Missing storage refuses.
The selected location is source wiring, not a claim that it exists or qualifies.

Open the root and each fixed component read-only, directory-only, no-follow and
close-on-exec. Hold all four descriptors until the complete chain has been
rechecked. Before opening each child, inspect its name without following links;
compare the opened descriptor to that observation. Recheck every parent/name and
descriptor before releasing ancestor ownership. Compare kind, uid/gid, mode,
device, inode, size, links, mtime and ctime seconds/nanoseconds; exclude atime.
No cross-filesystem mount, symlink, inode substitution or metadata drift is accepted.

The source owner is single-use. It begins with all descriptors -1, retains every
opened descriptor until one close attempt, and never retries an uncertain close.
On success only the store descriptor remains privately owned; its consumer must
release it once. Any release uncertainty stays terminal and preserves the number.
Ancestor close failure prevents returning a usable store, even if all other
owned closes succeed. This is descriptor accounting, not old-writer retirement.

## Frozen failure expectations

| Case | Required result |
|---|---|
| O01 | Installed boot qualification absent | Clear intent, refuse before any path/store callback; no PF, clock or watchdog operation |
| O02 | Null, reused or nonempty owner / intent absent | Refuse without OS calls; never reinitialize retained ownership |
| O03 | Any root/name/open/stat failure | Refuse, make one close attempt for each descriptor actually obtained, retain every failed close; owner cannot retry |
| O04 | Wrong kind, uid/gid, mode, zero links, invalid timestamp or cross-device child | Refuse with bounded owned closes, no record reads |
| O05 | Inode, mode, ownership, size, links, mtime/ctime drift at opened or final chain check | Refuse; never use only a matching checksum/path string |
| O06 | Close failure for any ancestor | Refuse usable output, attempt remaining known owned closes once, retain uncertain descriptor without blind retry |
| O07 | OS returns a descriptor below3 | Treat it as owned but unusable, close once; retain if that close fails |
| O08 | Successful open | Exact fixed chain checked, three ancestor closes, only private leaf held; no authority/epoch minted |
| O09 | Successful release | One leaf close; owner is spent; second release/open has zero callbacks |
| O10 | Leaf release failure | Terminal unsafe, leaf number retained, no retry API |
| O11 | Connected qualified source preparation | Open fixed store, run the real pending reader, close store once; return intent only after all known closes succeeded |
| O12 | Reader failure, unknown record close or store close failure | Clear intent; retain pending/file/store uncertainty; never expose partial recovery selection |

Independent literal fake expectations must cover each call failure, root and
child metadata drift/inode replacement, cross-device rejection, low descriptors,
all close-failure ownership and closed-entry zero callbacks. Tests intercept
individual OS boundaries and link the actual opener/boot composition/pending
reader, never a fake authority issuer or a substitute selection model. A separate
source composition fixture may replace only the constant admission boundary to
exercise otherwise dormant calls; installed entries still link the real refusal.

## Qualification boundary

The opener establishes only protected namespace/descriptor structure at observed
boundaries. It cannot prove exclusivity against another root writer, immutable
publication, filesystem crash durability, reset/controller fencing, absence of
late native work, boot ordering/override exclusion or installed PF agreement.
Those remain joint native/storage/hardware/authority gates; the fixed installed
admission has no positive issuer. The [fresh initial baseline reader](fresh-baseline-boot-source.md)
supplements pending selection without providing enrollment. Enrollment, journal writer, bundle verifier,
PF restore, forwarding and ordinary startup ownership are still absent. Neither
this source nor fake success activates a writable workflow or changes M1.
