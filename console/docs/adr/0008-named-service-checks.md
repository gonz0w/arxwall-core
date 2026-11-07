# ADR 0008: Named local service reports

Status: Implementation candidate for Console #31. Date: 2026-10-15.

Core's reviewed boundary (PR #83, runtime PR #84) fixes
[service-checks v1](https://github.com/gonz0w/arxwall-core/blob/211d224c74da5a59ee69a24d17b23df0f2eda845/docs/contracts/service-checks-v1.md),
including Console labels and failure semantics. This decision implements that
consumer within the existing browser boundary; it adds no native authority.

Add `/system/checks` alongside collection health and process observations.
Each view makes exactly one authenticated public `service-checks` read. Browser
selectors accept only a literal canonical generation, never a check target,
command, paging or encoded alias. The System subnavigation preserves the returned
generation. The existing global refresh is the only collection request. Ordinary
links and full HTML remain usable without JavaScript; manual HTMX returns the
identical workspace. No polling or new dependency is added.

The independent decoder requires the single fixed descriptor, local-daemon-report
scope, consistent fact count, intervals and known/missing result relationship.
A ready report needs a successful latest attempt and freshness within 30 seconds.
Backward read-time clock movement can retain stale evidence. Unknown additive
state/status/result values render Unknown, never a successful health indication.
Future predicates require their own contract review.

Use the exact predicate label “ntpd reports clock synchronized”, scope “Local
daemon report”, and “Reported synchronized”, “Reported unsynchronized” or
“Unknown”. Prepend Stale to retained evidence. Show freshness, collection result,
latest attempt and original successful fact interval separately. Local absence,
unsynchronized reports and failed collection do not create an appliance alarm.
Health and enablement remain unknown; no accuracy/trust/protection inference or
service controls. A discrete report uses existing semantic text and definition
lists; a chart adds no useful meaning here.

Old Core's authenticated 404 shows explicit unavailable; pending, expired,
backend authentication and transport failures clear facts with their existing
qualified error behavior. No native fallback, automatic retry or substitution
from process presence. Synthetic public vectors retain pinned provenance.

Host, scoped native consumer and browser evidence are separate from actual
ntpd-to-browser composition, independent Conformance, installed services,
forwarding/resources and full browser/M1 acceptance. See the M1 Test Design.
