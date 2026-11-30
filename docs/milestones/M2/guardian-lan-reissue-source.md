# Same-job LAN challenge reissue source

Source candidate for #45/#47 under [change-plans-v1](../../contracts/change-plans-v1.md#job-and-confirmation),
lines108–125. Native/platform/verifier gates remain false. No target operation,
listener, TLS exchange, real credential, account, signal or child was executed.

`arx_guardian_lan_reissue` takes only the opaque original LAN owner. It returns0
while that SAME original child is still retiring,1 after a new nonce and listener
are established, and-1 on refusal/uncertainty. The trusted guardian caller and
native qualification remain separate; this private method is not a public proof
or reissue-provider interface.

Before new issuance, it revokes admission to the old nonce and attempts to close
the old listener once. It never reads an old result during retirement. Nonblocking
wait/once escalation and parent descriptor cleanup retain the original identity;
unknown wait, clock or close state cannot be reset into a new attempt. No new
entropy/listener operation occurs before known retirement and all old FD closure.

Reissue checks the SAME actual ACTIVE activation, complete unchanged job binding,
protected administrator record and cached installed-map profile. Consumed or
confirmation-attempted work cannot reissue. The original watchdog deadline and
16-total-child-attempt bound never restart. Each new issue lasts at most30seconds,
capped by that original deadline; an expired challenge can be replaced only while
the original job is still eligible. Issuance is bounded to16 attempts including
the initial one. Entropy failure, zero or any previously issued nonce refuses
without an in-call retry; the attempt stays spent. Successful nonces are retained
in a bounded history, including one whose later listener setup fails.

The existing FD slots are reused only after known retirement. Fixed private
histories preserve each original PID, FD receipts, close attempts, wait outcome
and signal attempts, plus each issue's nonce, times and listener-close attempt.
They are actual process-local bookkeeping, not an exported cleanup or authority
receipt. No old PID or uncertain history is cleared to permit replacement.

Focused fixtures use only intercepted boundaries and public synthetic bytes.
The second independent528-byte oracle changes the nonce and issue/expiry to7s/37s;
the capped oracle uses110s/121s with the original121s deadline. They do not use the
production encoder or native entropy. Fresh same-port rebind/TCP-linger behavior
remains unqualified; a bind failure refuses, without REUSEADDR or adoption. Cases cover same-owner GET→reissue→old POST
denial→fresh POST, forged old private result nonce, pending/unknown retirement,
expiry, unchanged lineage, nonce collisions/ABA, both budgets and faults. Source
checks and independent review are recorded separately; no native acceptance follows.

Guardian startup/caller authority, real endpoint/certificate custody and trust,
OpenBSD8.0 PF/TLS/loader/leaf/resource/cleanup/timing qualification, and repeated-job
journal/bundle rollover remain outside this increment. No120-second deadline,
watchdog period, durable state, rollover or supervisor-loss recovery is created.

Focused validation: strict cached host C compilation and all57 intercepted owner
modes passed (the previous40 plus17 reissue cases). After strengthening the
revocation-order assertions, a fresh strict build and only the17 affected reissue
modes passed again. Both owned check launchers were reaped/observed absent, with
no timeout, cancellation, kill or registered startup child. A focused Go test
also consumes the same independent public replacement bootstrap: the actual
leaf parser/form evaluator rejects the previous nonce, accepts the replacement,
and binds its result to the replacement nonce without changing the job/deadline.
The pure leaf package tests and scoped vet passed. No native platform61, TLS,
broad verification, CI, credential or operational campaign was repeated. These
source results do not qualify native behavior or open any admission gate.
