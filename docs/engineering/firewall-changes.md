# Firewall changes on an isolated gateway

Use **Access → Firewall changes** for a complete [policy v1](../contracts/policy-v1.md)
draft. The [gateway setup](gateway-setup.md) format is a separate preview.
Keep a recovery console open. Use only the commissioned OpenBSD 8.0 amd64
lab profile with working watchdog, enrolled administrator and an independent
LAN client that trusts this appliance's verifier certificate.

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

After successful setup, start the foreground process in its own terminal.

```sh
/usr/sbin/chroot -u _arxcore -g _arxcore / /usr/local/sbin/arxwall-core serve-changes
```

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
2. Acknowledge the loss of all existing connections. Choose **Continue to
   LAN authorization** once. Keep this tab open. The plan lasts five minutes.
3. Open **Review and authorize apply** on the pinned HTTPS address. Read
   the authenticated summary and compare the exact plan ID and candidate.
   Enter the enrolled administrator secret only at the LAN verifier.
   Its short-lived challenge can expire while reading. Acknowledge the
   disconnect there and authorize the exact apply.
4. Reconnect immediately on the LAN. Use **Confirm this candidate** on a fresh
   TLS connection. Compare the revision again and explicitly authenticate.
   Each LAN challenge lasts at most 30 seconds from issue. This includes time
   before the browser connects. The 120-second confirmation window starts
   when the guardian arms recovery, before PF changes. Activation and
   reconnecting consume part of that window. For automatic rollback,
   withhold confirmation and verify the outcome after the deadline.
   Browser closure and refresh never stop or extend the timer.
5. Choose **Check change status** in the original session after settlement.
   Expect **Policy confirmed** or **Previous policy restored**. Either
   result requires the exact attempt and the matching current policy.
   The guardian pauses requests during authorization and activation. If
   the response is lost, do not repeat apply. Check the original session
   and verify the installed state at the recovery console if uncertain.

Only one plan is retained. A restart, expired login, replaced attempt,
changed facts or unverifiable outcome can prevent reconciliation. Never
infer rollback from elapsed time. The guardian owns recovery independently.

## End the session

Sign out and stop the foreground Console and Core processes. Revoke the
separate change verifier and destroy its client copies and operator login
before returning to ordinary operation. Rotation of the two reader credentials
does not rotate the change bearer. No service starts automatically.
See the [relay contract](../contracts/firewall-console-v1.md) for limits.
