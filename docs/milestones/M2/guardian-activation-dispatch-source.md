# Guardian activation dispatcher

This source connects an original guardian run to the existing direct-LAN review,
activation, confirmation, and recovery owners. It tracks Core #45 and #47.

Private intent protocol V2 operation 11 uses the retained observed plan's request
key and a 32-byte plan ID payload. The request must match the same plan's expected
epoch, sequence, and confirmed revision. It opens administrator review only.
The standard V2 response and status fields remain planning data. Existing
V1 messages retain their meaning. No public HTTP route is added.

After the intent peer closes, the guardian polls the direct-LAN review. Only the
real grant can prepare the protected job. The dispatcher assigns one recovery ID
before preparation and arms the supplied qualified watchdog profile before
attempting a load. It pauses the intent socket while the transaction is in
progress and owns watchdog progress independently of Core. It checks expiry
before servicing confirmation. The existing LAN owner verifies and consumes
confirmation, while the install owner settles and verifies the new map. Expiry
or orderly shutdown recovers through the original prepared owner. No uncertain
result is converted into successful confirmation, a new attempt or a competing
rollback. Known settlement and LAN cleanup must precede release.
The installed map retains its own released watchdog record after the
dispatcher returns to idle. A later attempt gets separate watchdog state.

The installed profile and admission issuers still refuse. There is no caller
configuration, root flag, environment escape, default period or synthetic
receipt that enables activation. Any isolated end-to-end qualification must
first supply genuine boot/install ownership, commissioning, both bound verifier
paths and a qualified watchdog profile. Test-specific intercepted fixtures
exercise the dispatcher without conferring runtime authority.
