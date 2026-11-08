# Conformance architecture

Conformance tests the public management contract and native network effects using
independent clients. It never imports Core internals or shares the rule compiler.
Test packets originate from independently controlled disposable peers; private
implementation assertions cannot substitute for observed forwarding behavior.

M1 verifies the read contract, caller/authentication boundaries, freshness/error
semantics and no-change behavior. Later milestones add dual-stack access matrices,
NAT/VPN clients, crash/lockout recovery, lease expiry and native failure evidence.
Fixtures, source versions, OpenBSD errata, topology and result receipts belong to
each candidate. Skipped or mocked checks do not qualify native support.
