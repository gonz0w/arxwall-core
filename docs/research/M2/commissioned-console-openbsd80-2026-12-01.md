# Commissioned Console package on OpenBSD 8.0 amd64

This run follows the ordinary Console package installation with a fresh,
per-installation commissioned build. The test uses the merged Core and
Bootweave sources and a new 16 GiB target disk. The lab signer and provisioning
media belong to this installation. [Earlier package results](../M1/console-package-openbsd80-2026-11-29.md)

| Input | Revision or SHA-256 |
| --- | --- |
| Arxwall | `6e5b8b1ba8616814d3554673015d7662f87d7792` |
| Bootweave | `304b6dc2c058af43d89306082c9a69433e8d03cd` |
| Signed commissioned package | `1a432525937db8dba702b55273bcc97e46a127f9f01b05360808547b2b908993` |
| Authenticated installer ISO | `fecc2ae0d90ca554194e0acedc9211854617707cdfb192c74f4d1754db734df2` |

The OpenBSD builder ran the fixed policy compiler with a fresh installation
identity and built the package against the resulting profile. All three
commissioned-history fixtures passed. Bootweave verified the package
signature and bound its setup entry to the installer site set. Its stock
installer checks passed, including 27 native tests.

The media assembly script initially passed the output filename `boot.rd`
to `gzip -t`. OpenBSD gzip rejected the filename suffix. Reading the same
compressed bytes on standard input passed. The builder repeated the ramdisk
readback and compared the decompressed kernel before exporting the ISO.

## Installed behavior

The installer authenticated the media, installed the signed package and
completed commissioning on the blank target. It exited zero, synced the disk
and halted. The next boot ran recovery before enabling networking. The LAN
connected the appliance to a single test peer. The WAN had no uplink.

An ordinary user started the installed Core and Console, checked Core with
the CLI, signed in and exercised the six navigation views and an htmx reload.
The Console rejected a foreign origin and revoked the session on logout.
Both processes exited. The live PF rules, selected policy record and watchdog
settings matched their values before the Console check.

A peer then reviewed the plan, authorized a change over TLS and confirmed
it on a fresh connection. The appliance armed the watchdog on apply and
disarmed it on confirmation. The live PF ruleset stayed at the applied value.

The appliance cold-booted from that disk with the same confirmed commit and
PF rules. The peer authorized a different change and withheld confirmation.
The test observed the previously confirmed PF rules and a disarmed watchdog.
A new authenticated status request succeeded. The interval from the pending
readback through that final check was 120.8 seconds. Both guests shut down.

| Observed state | Sequence | Watchdog period (s) | Live PF ruleset SHA-256 |
| --- | ---: | ---: | --- |
| Commissioned boot | 0 | 0 | `df135ac5e8ca250f197812e3ffc14a6bf464b820d26128a9b1693df006134d21` |
| First apply | 1 | 10 | `51be8fe7b4a2a6cca7f1ac651869686184bdc6f6aa86443bc355b0609598e60d` |
| Confirmed | 2 | 0 | `51be8fe7b4a2a6cca7f1ac651869686184bdc6f6aa86443bc355b0609598e60d` |
| Cold boot | 2 | 0 | `51be8fe7b4a2a6cca7f1ac651869686184bdc6f6aa86443bc355b0609598e60d` |
| Second apply | 3 | 10 | `3aac9a3d45d65fb0b766c531976f93b3bef3d83f791b24f18101f8933f7267e0` |
| Automatic rollback | 4 | 0 | `51be8fe7b4a2a6cca7f1ac651869686184bdc6f6aa86443bc355b0609598e60d` |

## Test conditions and limits

Two test-script errors stopped earlier runs before any policy change. The
serial parser initially missed a checksum on the same line as a shell
prompt. A later assertion assumed that each new boot reused the initial
checkpoint selector. Recovery creates a new boot checkpoint. The corrected
run checked the confirmed policy commit, record sequence and live PF
rules across reboot. The original failures remain in the lab records.

The VM used the QEMU IPMI watchdog, static test addressing and the appliance
profile with SMTP disabled. The Console check used its loopback development
profile and an HTTP client. Physical watchdog and NIC behavior still need
hardware qualification. Safari and human screen-reader results are tracked
under [Core #139](https://github.com/gonz0w/arxwall-core/issues/139).
