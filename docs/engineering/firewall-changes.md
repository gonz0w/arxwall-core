# Firewall changes on an isolated gateway

Use **Access → Firewall changes** for a complete [policy v1](../contracts/policy-v1.md)
draft. The [gateway setup](gateway-setup.md) format is a separate preview.
Keep a recovery console open. Use only the commissioned OpenBSD 8.0 amd64
lab profile with working watchdog, enrolled administrator and an independent
LAN client that trusts this appliance's verifier certificate.

## Stage a fresh LAN identity

Use a disposable clone of a commissioned test appliance with a recovery
console and a clean, stopped backup. No activation may be pending. Keep
the operator disconnected and the relay stopped and disabled. The pair is
sealed into a per-target package. Replacing either file alone can prevent
the next boot. This is an offline lab upgrade with a cold restart.

1. Check the gateway and peer clocks against current UTC. From the root
   console, use the reviewed [staging script](../../packaging/openbsd/stage-verifier.sh)
   on trusted media or the installed copy. Replace the sample IP with the
   existing literal LAN management address.

   ```sh
   /bin/ksh /usr/local/share/arxwall/stage-verifier.sh prepare 192.0.2.1
   ```

   The script creates a new root-only `/etc/arxwall/confirmation.next`.
   It issues one 30-day server certificate and removes the dedicated
   issuer private key. A pre-existing staging directory blocks preparation.
   Check the displayed validity dates. After any failure, discard the
   test clone, including any incomplete keys.
2. Transfer only the two printed hashes to the offline builder over a
   trusted path. Write each hex digest plus a newline to the matching
   `ARX_RUNTIME_CERT.sha256` or `ARX_RUNTIME_KEY.sha256` in a copy of the
   original [commissioning profile](../../packaging/openbsd/README.md#per-install-commissioning-candidate-for-the-isolated-80-amd64-profile).
   Preserve the other pins. Rebuild, sign and verify the commissioned
   package. Check its signer and digest before installing on the clone.
3. After installing the matching package and before rebooting, validate
   the staged pair against the signed pins and expected IP. Check that
   no service or other operator is changing this clone.

   ```sh
   (
       set -eu
       cd /etc/arxwall
       test "$(sysctl -n kern.watchdog.period)" = 0
       test ! -e confirmation.previous && test ! -L confirmation.previous || exit 1
       /bin/ksh /usr/local/share/arxwall/stage-verifier.sh check 192.0.2.1
       mv confirmation confirmation.previous
       mv confirmation.next confirmation
       sync
   )
   ```

   These renames are separate operations. On interruption or mismatch,
   discard the clone and return to the intact baseline. Do not boot a
   partially upgraded disk. Keep the old key confined to this disposable
   clone and destroy it with the clone.
4. Power down and start a new VM process from the upgraded disk. Verify
   recovery and the guardian before use. Transfer only the public
   `confirmation/issuer.crt` to the dedicated LAN client's test trust
   store using an authenticated route. Check the certificate pin and IP.
   Never install the test issuer as a system-wide trust anchor. Replace
   the identity before expiry and remove the old trust entry.

## Start the operator session

The [normal reader](../../packaging/openbsd/README.md#provision-the-planning-reader)
remains read-only. Provision it first and stop its worker and supervisor.
Use the local root console for the following one-time setup. The existing
protected directories must already be present. The new bearer authorizes
planning and opening an independent review. It cannot supply an apply grant.

```sh
(
    set -eu
    set -o pipefail
    set -C
    umask 077
    cd /etc/arxwall/core
    test ! -e changes.sha256 && test ! -L changes.sha256 || exit 1
    cd clients
    test ! -e changes.token && test ! -L changes.token || exit 1
    openssl rand 32 | openssl base64 -A | tr '/+' '_-' | tr -d '=\r\n' > changes.token
    echo >> changes.token
    test "$(stat -f %z changes.token)" = 44
    tr -d '\n' < changes.token | sha256 -q > ../changes.sha256
    chgrp _arxcore ../changes.sha256
    chmod 0640 ../changes.sha256
)
```

After successful setup, select exactly one startup mode. For a persistent
test appliance use [supervision](#supervise-the-change-relay). For a
foreground session run the following command in its own terminal.

```sh
/usr/sbin/chroot -u _arxcore -g _arxcore / /usr/local/sbin/arxwall-core serve-changes
```

## Supervise the change relay

Use the staged identity above, the existing protected planning profile
and the separate change credential. Stop and disable `arxwall_planning`
if installed. Stop any foreground relay. Install the inert template only
on an isolated test appliance from its local root console.

```sh
(
    set -eu
    target=/etc/rc.d/arxwall_changes
    test ! -e "$target" && test ! -L "$target" || exit 1
    install -o root -g wheel -m 0555 /usr/local/share/arxwall/arxwall_changes.rc "$target"
    rcctl enable arxwall_changes
    rcctl start arxwall_changes
    rcctl check arxwall_changes
)
```

The service checks the installed certificate pin and verifies the local
chain on startup. The LAN client must still validate the certificate,
time and address on each connection. The guardian starts first. The
supervisor checks the shared startup lease and allows up to three worker
restarts with one, two and four seconds of backoff. Each worker reads the
current authority before listening. A supervisor process alone does not
prove readiness. Sign in and verify the current policy in Console.

After an upgrade compare the installed rc.d copy with the package template.
A stopped supervisor requires operator intervention or another enabled
boot. Never submit a replacement request to recover lost tracking state.

## Connect the operator

Use a private operator workstation on the test LAN with the matching Console.
Use a trusted loopback tunnel to Core if running off the appliance. Preserve
Core's original Host with `--core-authority 127.0.0.1:8181` and supply the
local tunnel address with `--core-endpoint`. Never expose either loopback
HTTP service to the LAN. A local browser needs a separate direct route to
the HTTPS verifier. Verify its address and certificate independently.

Use two existing private directories owned by the unprivileged Console user
with mode 0700. Put protected copies of `management.token` and `changes.token`
in the Core client directory with mode 0600. Keep the administrator secret
and planning bearer out of both directories. Start from an initialized Console
state directory containing the ordinary `console.token`. Create a new operator
login once. Replace the sample paths and verifier address before running.

```sh
arxwall-console init --state-dir /home/operator/console --firewall-changes
arxwall-console serve --development --state-dir /home/operator/console \
    --core-state-dir /home/operator/client --firewall-changes \
    --lan-verifier 192.0.2.1
```

Use a literal IP address. Omit port 443 and bracket IPv6. Sign in at the
displayed loopback address with `operator.token`. The normal Console login
does not authorize this session. Keep the browser and OS user isolated.

## Review, apply and recover

1. Open **Access → Firewall changes**. Compare the confirmed revision with
   your starting point. Paste the complete [firewall draft](firewall-drafts.md)
   and choose **Prepare review**. Choose **Show review** once compilation
   finishes. Check LAN access and translations. Read **Proposed rule order**
   from top to bottom. It includes unchanged rules, so you can see which
   earlier rules might take precedence. Disabled rules and rules with no
   matching addresses do not grant access. Check the compiled PF digest,
   compiler coverage limits and **PF changes in rule order**. Stop if the
   LAN client would lose access. If **Review unavailable** appears, choose
   **Check change status** to read the same attempt again. Do not resubmit.
2. To abandon the plan, choose **Withdraw review** before LAN authorization.
   Leave the disconnect box unchecked. Wait for **Review closed** and
   compare the confirmed sequence and revision. Choose **Read current
   policy identity** to start again. If withdrawal is unverified, use
   **Check change status** in that tab. If still uncertain, use the
   recovery console. Do not repeat the decision.
3. To proceed instead, acknowledge the loss of all existing connections.
   Choose **Continue to LAN authorization** once. Keep this tab open.
   The plan lasts five minutes. Withdrawal is unavailable after handoff.
4. Open **Review and authorize apply** on the pinned HTTPS address. Read
   the authenticated summary and compare the exact plan ID and candidate.
   Enter the enrolled administrator secret only at the LAN verifier.
   Its short-lived challenge can expire while reading. Acknowledge the
   disconnect there and authorize the exact apply.
5. Reconnect immediately on the LAN. Use **Confirm this candidate** on a fresh
   TLS connection. Compare the revision again and explicitly authenticate.
   Each LAN challenge lasts at most 30 seconds from issue. This includes time
   before the browser connects. The 120-second confirmation window starts
   when the guardian arms recovery, before PF changes. Activation and
   reconnecting consume part of that window. For automatic rollback,
   withhold confirmation and verify the outcome after the deadline.
   Browser closure and refresh never stop or extend the timer.
6. Choose **Check change status** in the original session after settlement.
   Expect **Policy confirmed** or **Previous policy restored**. Either
   result requires the exact attempt and the matching current policy.
   The guardian pauses requests during authorization and activation. If
   the response is lost, do not repeat apply. Check the original session
   and verify the installed state at the recovery console if uncertain.

Only one plan is retained. A restart, expired login, replaced attempt,
changed facts or unverifiable outcome can prevent reconciliation. Never
infer rollback from elapsed time. The guardian owns recovery independently.

## End the session

Sign out and stop the operator Console. Stop the foreground Core process
or run `rcctl stop arxwall_changes` and `rcctl disable arxwall_changes`.
Check that the worker and loopback listener have exited. Revoke the
separate change verifier and destroy its client copies and operator login
before returning to ordinary operation. Rotation of the two reader credentials
does not rotate the change bearer. Only explicitly enabled services start at boot.
See the [relay contract](../contracts/firewall-console-v1.md) for limits.
