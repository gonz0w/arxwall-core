# Dependencies and automatic NAT mappings

Status: Proposed. Date: 2026-10-08.

## Proposed decision

Keep VPN NAT traversal and automatic application mapping as separate requirements.
Use native iked/WireGuard facilities for the scoped VPN profiles. UPnP IGD,
NAT-PMP and PCP require a separately designed mapping service around PF.
No implementation is selected in M0; M6 compares a small first-party service with
reviewed external implementations using the same security and maintenance rubric.
New local protocol code is not presumed safer because it is first party.

## Mandatory mapping policy

Mappings are explicitly enabled for named networks; default target is the validated
requesting host. Deny third-party destinations and prohibited ports by default.
Enforce configured port ranges, lease duration, quotas, collision behavior and
expiry across restart. Audit creation/refresh/revoke, display exposure, and support
immediate operator revocation. The full design must address protocol differences,
source spoofing, replay, address churn, quotas and PF generation integration.
No mapping service may issue arbitrary privileged commands or broad allow rules.

## Dependency acceptance

Review source/license/provenance, maintainers, vulnerabilities, privileges,
resource budgets, native backend support, update/removal, recovery and independent
tests. Record exact inputs. Rejected or deferred dependencies remain visible in
the capability matrix. IDS/IPS and general external integrations use later ADRs.
