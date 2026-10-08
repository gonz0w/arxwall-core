# Synthetic native format fixtures

These outputs come from the isolated QEMU OpenBSD 7.9 AMD64 research candidate
identified in [the aggregate receipt](../../../docs/research/M1/native-observation-2026-10-08.json).
They contain the builder's synthetic interfaces and loopback/user-network routes;
no lab gateway, NAS, compute inventory, packet capture or personal configuration
is used. Only trailing spaces/tabs are removed. Original-output and fixture
SHA-256 values are recorded separately.

The PF label fixture has no labeled-rule rows and includes limiter headings.
Interface counters repeat on link/address rows. Route fields render with native
width/truncation; these are format inputs, not complete topology/IPv6/counter-width
qualification or a supported production parser. Add independent adversarial and
populated-rule fixtures before shipping collectors.
