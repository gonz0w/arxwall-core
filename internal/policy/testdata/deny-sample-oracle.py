#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Freeze independent L-P01/1 source literals before Go implementation.

This standard-library-only author reads the hash-pinned, previously independent
publication literal catalog. It never imports a renderer, another oracle or Go.
Unchanged native lines are retained literally. New scalar access predicates and
the exact adjacent sampler transformation are independently specified below.
Product tests consume the JSON literals and must not execute this author.
These are inert source expectations, not a PF parser or native packet proof.
"""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re


HERE = Path(__file__).parent
OUT = HERE / "deny-sample-independent.json"
OLD = HERE / "publication-independent.json"
OLD_SHA256 = "b1cd897e6e99b275a0e04ef3d889bc23fd37927dee55c157c0e0796c8d057409"
PROFILE = "openbsd-7.9-routed-static-deny-sample-v1"
HEADER = "# Arxwall L-P01/1 declared-static explicit-deny sample preview"
OLD_GAP = "Static IPv4 TCP/UDP source NAT and publication are supported; bounded logging is unsupported."
NEW_GAPS = [
    "Static IPv4 TCP/UDP source NAT/publication and explicit-deny log selection are supported as source previews; allow logging is unsupported.",
    "Deny log matches are sampled intent, not observed final disposition or a strict kernel-rate/resource bound.",
    "Logging sink ownership, metadata-only collection and runtime bounded retention are unqualified and unavailable.",
]


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def text(value):
    return canonical(value).decode("utf-8")


def digest(value, domain=b""):
    return "sha256:" + sha256(domain + value).hexdigest()


def normalized(policy):
    p = deepcopy(policy)
    for key in ("zones", "services", "translations"):
        p[key].sort(key=lambda item: item["id"])
    for z in p["zones"]:
        z["interfaces"].sort()
        z["networks"].sort()
    for s in p["services"]:
        s["ports"].sort(key=lambda item: (item["first"], item["last"]))
        s["icmp_types"].sort()
    for r in p["rules"]:
        r["source"]["cidrs"].sort()
        r["destination"]["cidrs"].sort()
    for t in p["translations"]:
        if t["kind"] == "source-nat-ipv4":
            t["source_cidrs"].sort()
    p["management_path"]["source_cidrs"].sort()
    return p


def native(line):
    return line.startswith(("pass ", "block ", "match "))


def context(row, clear=False):
    p = json.loads(row["policy_json"])
    f = json.loads(row["facts_json"])
    e = row["expected"]
    review = json.loads(e["canonical_utf8"])
    lines = e["pf_utf8"].splitlines()
    assert lines[0] == "# Arxwall F-P01/1 declared-static publication preview"
    if clear:
        assert not p["translations"], "clear only a literal translation-free base"
        labels = {label for r in review["rules"] for label in r["labels"]}
        lines = [line for line in lines
                 if not any(line.endswith(' label "' + label + '"') for label in labels)]
        p["rules"] = []
        review["rules"] = []
    return [p, f, review, lines]


def rule(identity="sample-deny", family="ipv4", protocol="tcp", enabled=True,
         bounded=True, action="deny", sources=None, destinations=None, ports=None):
    v6 = family == "ipv6"
    service_id = "web" if protocol == "tcp" and ports is None else "sample-" + protocol
    r = {"id": identity, "name": "Selected deny · Δ <&>", "enabled": enabled,
         "action": action, "family": family,
         "source": {"zone_id": "wan", "cidrs": sources or [
             "2001:db8:3::10/128" if v6 else "203.0.113.0/25"]},
         "destination": {"zone_id": "lan", "cidrs": destinations or [
             "2001:db8:1::20/128" if v6 else "192.0.2.20/32"]},
         "service_id": service_id, "log": "bounded" if bounded else "none"}
    service = {"id": service_id, "name": "Selected service", "protocol": protocol,
               "ports": ports if ports is not None else (
                   [{"first": 443, "last": 443}] if protocol in ("tcp", "udp") else []),
               "icmp_types": [8] if protocol == "icmp" else [128] if protocol == "icmp6" else []}
    return r, service


def append_rule(ctx, specification, effective_sources=None, effective_destinations=None):
    """Independent scalar contract writer; effective sets are reviewer literals."""
    p, _, review, lines = ctx
    r, service = deepcopy(specification)
    existing = next((s for s in p["services"] if s["id"] == service["id"]), None)
    if existing is None:
        p["services"].append(service)
    else:
        assert existing["protocol"] == service["protocol"]
        assert existing["ports"] == service["ports"]
        assert existing["icmp_types"] == service["icmp_types"]
        service = existing
    p["rules"].append(r)
    src = sorted(r["source"]["cidrs"] if effective_sources is None else effective_sources)
    dst = sorted(r["destination"]["cidrs"] if effective_destinations is None else effective_destinations)
    if not r["enabled"]:
        src, dst = [], []
    labels, emitted = [], []
    base = "arx_r_" + r["id"].replace("-", "_")
    proto = service["protocol"]
    selections = []
    for port in service["ports"]:
        selections.append(" port " + str(port["first"]) + (
            ":" + str(port["last"]) if port["first"] != port["last"] else ""))
    for typ in service["icmp_types"]:
        selections.append(" " + proto + "-type " + str(typ) + " code 0")
    ordinal = 0
    for source in src:
        for destination in dst:
            for selection in selections:
                predicate = (" " + ("inet6" if r["family"] == "ipv6" else "inet")
                             + " proto " + proto + " from " + source
                             + " to " + destination + selection)
                if r["action"] == "deny":
                    label = base + "_d_" + str(ordinal)
                    emitted.append('block in quick on "em0"' + predicate + ' label "' + label + '"')
                    labels.append(label)
                else:
                    state = (" flags S/SA" if proto == "tcp" else "") + " keep state (if-bound)"
                    incoming, outgoing = base + "_i_" + str(ordinal), base + "_o_" + str(ordinal)
                    emitted.extend([
                        'pass in quick on "em0"' + predicate + state + ' tag "' + base + '" label "' + incoming + '"',
                        'pass out quick on "em1"' + predicate + state + ' tagged "' + base + '" received-on "em0" label "' + outgoing + '"',
                    ])
                    labels.extend([incoming, outgoing])
                ordinal += 1
    assert lines[-1] == 'block quick all label "arx_default"'
    lines[-1:-1] = emitted
    review["rules"].append({
        "intent": deepcopy(r), "service": deepcopy(service), "source_cidrs": src,
        "destination_cidrs": dst, "labels": labels, "native_rule_count": len(labels),
        "source_nat_fragments": ([{"source_cidr": s, "translated_address": "", "translation_id": ""}
                                  for s in src] if r["enabled"] and r["action"] == "allow" else []),
        "disposition": "disabled" if not r["enabled"] else "emitted" if labels else "empty",
    })
    return r


def convert(ctx, name, note):
    p, f, review, old_lines = deepcopy(ctx)
    p = normalized(p)
    by_id = {r["id"]: r for r in p["rules"]}
    samples = {}
    for row in review["rules"]:
        intent = by_id[row["intent"]["id"]]
        row["intent"] = deepcopy(intent)
        if intent["log"] == "bounded":
            assert intent["action"] == "deny"
            before = row["labels"][:]
            row["labels"] = []
            for label in before:
                assert re.fullmatch(r"arx_r_[a-z0-9_]+_d_[0-9]+", label)
                log_label = label.rsplit("_d_", 1)[0] + "_l_" + label.rsplit("_d_", 1)[1]
                samples[label] = (intent["id"], log_label)
                row["labels"].extend([log_label, label])
            row["native_rule_count"] = len(row["labels"])
    lines, selectors, index = [], [], 0
    for line in old_lines:
        label = re.search(r' label "([a-z0-9_]+)"$', line)
        if label and label[1] in samples:
            identity, log_label = samples[label[1]]
            assert line.startswith('block in quick on "')
            predicate = line[len("block in quick "):].rsplit(' label "', 1)[0]
            sampler = 'match in log (to pflog0) ' + predicate + ' max-pkt-rate 1/1 label "' + log_label + '"'
            lines.append(sampler)
            selectors.append({"rule_id": identity, "log_label": log_label,
                              "deny_label": label[1], "native_rule_index": index,
                              "deny_rule_index": index + 1})
            index += 1
        lines.append(line)
        index += int(native(line))
    lines[0] = HEADER
    assert len(selectors) == len(samples) <= 32
    assert index <= 4096
    pf = ("\n".join(lines) + "\n").encode("utf-8")
    assert len(pf) <= 1048576
    review["compiler_profile"] = PROFILE
    assert review["coverage_gaps"].count(OLD_GAP) == 1
    review["coverage_gaps"] = [NEW_GAPS[0] if s == OLD_GAP else s for s in review["coverage_gaps"]] + NEW_GAPS[1:]
    review["policy_revision"] = digest(canonical(p), b"arxwall-policy-v1\n")
    review["pf_sha256"] = digest(pf)
    review["native_rule_count"] = index
    review["logging"] = {
        "event_kind": "explicit-deny-match", "sink": "pflog0", "collector_status": "unavailable",
        "native_selector_limit": 32, "native_selector_count": len(selectors),
        "threshold": {"packets": 1, "seconds": 1, "semantics": "stock-pf-decaying"},
        "selectors": selectors,
    }
    raw, candidate = canonical(review), canonical(p)
    assert len(raw) <= 2097152 and len(candidate) <= 262144
    # Removing only newly inserted samplers preserves every original decision,
    # transformation, option, table and label in precisely the original order.
    stripped = [line for line in lines[1:] if not line.startswith("match in log (to pflog0) ")]
    assert stripped == old_lines[1:]
    native_lines = [line for line in lines if native(line)]
    for s in selectors:
        a, b = native_lines[s["native_rule_index"]], native_lines[s["deny_rule_index"]]
        assert b.startswith("block in quick ")
        assert a == "match in log (to pflog0) " + b[len("block in quick "):].rsplit(' label "', 1)[0] + ' max-pkt-rate 1/1 label "' + s["log_label"] + '"'
    expected = {
        "candidate_canonical_utf8": candidate.decode(), "candidate_canonical_hex": candidate.hex(),
        "candidate_canonical_byte_length": len(candidate), "policy_revision": review["policy_revision"],
        "facts_revision": review["facts_revision"], "pf_utf8": pf.decode(), "pf_sha256": digest(pf),
        "pf_byte_length": len(pf), "native_rule_count": index,
        "table_count": sum(line.startswith("table ") for line in lines),
        "canonical_utf8": raw.decode(), "canonical_hex": raw.hex(),
        "canonical_byte_length": len(raw), "review_sha256": digest(raw),
    }
    return {"id": name, "policy_json": text(p), "facts_json": text(f), "notes": note,
            "expected": expected, "selector_count": len(selectors),
            "legacy_refusal_before_facts": False,
            "legacy_refusal_facts_json": "",
            "legacy_bounded_refusal_with_valid_profile_facts": any(r["log"] == "bounded" for r in p["rules"])}


def refused(ctx, name, error, note, stage="deny-sample", facts=None):
    p, f, _, _ = ctx
    return {"id": name, "policy_json": text(p), "facts_json": text(f) if facts is None else facts,
            "expected_stage": stage, "expected_error": error, "expected_output": None, "notes": note}


def fixtures():
    old_raw = OLD.read_bytes()
    assert sha256(old_raw).hexdigest() == OLD_SHA256, "frozen independent publication literals changed"
    old = json.loads(old_raw)
    bases = {r["id"]: r for r in old["accepted"]}
    fresh = lambda: context(bases["empty-new-profile"], clear=True)
    yes, no = [], []
    for name in ("tcp-port-remap", "mixed-publication-and-snat", "snat-only-new-profile"):
        yes.append(convert(context(bases[name]), "zero-selectors-" + name,
                           "New profile with zero bounded intent; no profile fallback or changed ordinary lines."))
    yes.append(convert(fresh(), "empty-access-catalog", "No access or logging intent; fixed controls/default remain unsampled."))
    for family, protocols in [("ipv4", ("tcp", "udp", "icmp")), ("ipv6", ("tcp", "udp", "icmp6"))]:
        for proto in protocols:
            ctx = fresh()
            append_rule(ctx, rule(family=family, protocol=proto))
            yes.append(convert(ctx, family + "-" + proto, "One exact scalar selector and adjacent unchanged deny; no TCP SYN-only or state option."))
    ctx = fresh()
    append_rule(ctx, rule(enabled=False))
    yes.append(convert(ctx, "disabled-deny", "Bounded disabled deny remains in identity with empty effective sets and no sampler."))
    ctx = fresh()
    append_rule(ctx, rule(sources=["203.0.113.128/25"]), effective_sources=[])
    yes.append(convert(ctx, "protected-empty-source", "Declared protected /25 removes the whole source; no broad fallback selector."))
    ctx = fresh()
    append_rule(ctx, rule(destinations=["192.0.2.254/32"]), effective_destinations=[])
    yes.append(convert(ctx, "gateway-empty-destination", "Additional gateway host remains excluded and never logged by access intent."))
    ctx = fresh()
    append_rule(ctx, rule(sources=["198.18.10.0/32", "198.18.10.1/32"],
                          destinations=["192.0.2.20/32", "192.0.2.21/32"]),
                effective_sources=["198.18.10.0/31"], effective_destinations=["192.0.2.20/31"])
    yes.append(convert(ctx, "aligned-prefix-normalization", "Two aligned adjacent host pairs each collapse exactly to /31 before selector counting."))
    ctx = fresh()
    append_rule(ctx, rule(sources=["198.18.10.0/32", "198.18.10.2/32"],
                          destinations=["192.0.2.20/32", "192.0.2.22/32"],
                          ports=[{"first": 80, "last": 81}, {"first": 443, "last": 443}]))
    yes.append(convert(ctx, "eight-source-destination-port-fragments", "2 sources * 2 destinations * 2 port ranges; source-major/destination-major/range order."))
    for name, order in [("earlier-allow-skips-sampler", ("allow", "sample")),
                        ("earlier-deny-skips-sampler", ("deny", "sample")),
                        ("sample-before-later-allow", ("sample", "allow"))]:
        ctx = fresh()
        for i, action in enumerate(order):
            append_rule(ctx, rule(identity="ordered-" + str(i), action="deny" if action == "sample" else action,
                                  bounded=action == "sample"))
        yes.append(convert(ctx, name, "First-match source order remains semantic; selectors are never hoisted or shared."))
    ctx = context(bases["mixed-publication-and-snat"])
    append_rule(ctx, rule())
    yes.append(convert(ctx, "mixed-snat-publication-sampler", "All RDR/NAT lines, paired allowed ingress/egress state, tags and received-on remain literal; sampler uses post-DNAT target tuple."))
    ctx = context(bases["later-deny-stays-later"])
    ctx[0]["rules"][-1]["log"] = "bounded"
    yes.append(convert(ctx, "existing-later-deny", "Frozen publication deny transformed in place after its earlier linked allow; old deny label retained."))
    ctx = fresh()
    append_rule(ctx, rule(identity="a" + "b" * 29 + "-c", ports=[{"first": 1, "last": 65535}]))
    yes.append(convert(ctx, "id-and-port-range-boundaries", "32-byte ID and inclusive port range 1:65535; safe underscore labels with zero-based ordinal."))
    ctx = fresh()
    append_rule(ctx, rule(ports=[{"first": 1 + 2 * i, "last": 1 + 2 * i} for i in range(32)]))
    yes.append(convert(ctx, "selector-cap-32-one-rule", "32 disjoint scalar port selections consume the complete global sampler budget."))
    ctx = fresh()
    first = [{"first": 1 + 2 * i, "last": 1 + 2 * i} for i in range(16)]
    for identity in ("first-rule", "second-rule"):
        append_rule(ctx, rule(identity=identity, ports=first))
    yes.append(convert(ctx, "selector-cap-32-across-rules", "16 + 16 selectors; global count cannot reset at a new policy rule."))
    ctx = fresh()
    append_rule(ctx, rule(identity="first-rule", ports=first))
    r, s = rule(identity="second-rule", ports=[{"first": 101 + 2 * i, "last": 101 + 2 * i} for i in range(17)])
    s["id"] = r["service_id"] = "second-service"
    append_rule(ctx, (r, s))
    no.append(refused(ctx, "selector-cap-33-across-rules", "ErrBudget", "16 + 17 global selectors; whole candidate refuses nil without truncation."))
    ctx = context(bases["native-rule-cap-4096"])
    ctx[0]["rules"][-1]["log"] = "bounded"
    no.append(refused(ctx, "sampler-pushes-native-count-4097", "ErrBudget", "Frozen 4096-rule publication artifact plus exactly one sampler; selector count alone remains legal."))
    for enabled in (True, False):
        for malformed in (False, True):
            ctx = fresh()
            append_rule(ctx, rule(action="allow", enabled=enabled))
            no.append(refused(ctx, "bounded-allow-" + ("enabled" if enabled else "disabled") + ("-before-bad-facts" if malformed else ""),
                              "ErrUnsupported", "Unsupported allow logging refuses even when disabled, before declared facts parsing.",
                              facts="null" if malformed else None))
    for field, limit in (("policy_json", 262144), ("facts_json", 65536)):
        row = deepcopy(yes[4])
        row["id"] = field + "-exact-cap"
        row[field] += " " * (limit - len(row[field].encode()))
        row["notes"] = "Exact raw input cap; whitespace leaves canonical identities and all output bytes unchanged."
        yes.append(row)
        rejected = {"id": field + "-cap-plus-one", "policy_json": row["policy_json"],
                    "facts_json": row["facts_json"], "expected_error": "ErrInput",
                    "expected_stage": "parse" if field == "policy_json" else "deny-sample",
                    "expected_output": None, "notes": "One raw byte above the existing bound; no partial artifact."}
        rejected[field] += " "
        no.append(rejected)
    # Keep large native-bound fixtures in the old immutable catalog. Product
    # regressions must replay every old accepted/refused case through its old API.
    # This no-logging row pins acceptance at4096 under the distinct new profile.
    yes.append(convert(context(bases["native-rule-cap-4096"]), "native-cap-4096-zero-samplers",
                       "Complete existing cap remains4096, with the distinct new source/review profile and no added samples."))
    for name in ("target-wrong-route", "external-not-owned", "listener-exact", "earlier-deny-partial"):
        row = deepcopy(next(r for r in old["refused"] if r["id"] == name))
        row["id"] = "carried-publication-" + name
        row["expected_stage"] = "deny-sample"
        no.append(row)
    assert len({r["id"] for r in yes + no}) == len(yes) + len(no)
    return {
        "schema": "arxwall-deny-sample-independent-v1", "compiler_profile": PROFILE,
        "provenance": {"author": "independent reviewer", "publication_literals_sha256": OLD_SHA256,
                       "generation": "Python stdlib; hash-pinned old independent literal bytes plus reviewer-authored scalar predicates and exact sampler insertion. No Go/product/renderer/oracle import or invocation.",
                       "chronology": "Frozen before L-P01 Go implementation.",
                       "scope": "Declared source bytes and independent branch reasoning; no native syntax, flow, state, resource, collector or installed authority claim."},
        "accepted": yes, "refused": no,
        "branch_reasoning": [
            {"case": "previous-quick-winner", "result": "Original winner terminates before both adjacent new sampler and deny."},
            {"case": "predicate-false", "result": "Sampler and paired deny both miss; later original decisions stay available."},
            {"case": "over-threshold", "result": "PF skips only sampler; immediately adjacent exact quick deny still drops."},
            {"case": "selected-allocation-success", "result": "PF_MATCH observation may be emitted; exact following deny drops. Observation does not confirm final disposition."},
            {"case": "selected-allocation-failure", "result": "Default-drop path drops a tuple the unchanged adjacent deny intended to drop. Original reason/counter equivalence is not promised."},
            {"case": "state-hit", "result": "Stock state lookup precedes ordinary rule evaluation; no per-packet/state-hit sample coverage."},
            {"case": "translation", "result": "Sampler has no translation/tag/state/action modifier. Same-family match preserves existing post-DNAT tuple and prior translation binding; all original SNAT/RDR and pass text remains byte-identical."},
            {"case": "unavailable-sink-or-full-bpf", "result": "Observation can be lost. Source count32 and stock decaying1/1 are not strict global rate/CPU/RSS bounds."},
        ],
        "product_boundary_obligations": [
            "Replay every existing model/filter/SNAT/publication/change catalog unchanged through its existing API; old compilers refuse bounded intent using valid facts for each old profile. Preserve old error precedence for malformed facts.",
            "Replay all accepted outputs from independently parsed raw policy and native lines; verify exact predicates, no new permission, original-label order, indices, counts and all review fields.",
            "New mode shares existing charged-work, prefix4096, PF1MiB/review2MiB and native4096 accounting; exercise exact and one-short full compilation work limits and nil ErrBudget.",
            "Private nil/zero Candidate, detached returned buffers, repeated concurrent reads and bounded fuzz remain implementation test obligations.",
            "Native parser numbering and TCP/action defaults, pressure, installed artifact generation, capture ownership and privacy require separately authorized disposable qualification.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.write == args.check:
        parser.error("choose --write or --check")
    obj = fixtures()
    raw = (json.dumps(obj, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode()
    if args.write:
        with OUT.open("xb") as stream:
            stream.write(raw)
    else:
        assert OUT.read_bytes() == raw, "frozen independent literals differ"
    print(json.dumps({"accepted": len(obj["accepted"]), "refused": len(obj["refused"]),
                      "bytes": len(raw), "sha256": sha256(raw).hexdigest()}))


if __name__ == "__main__":
    main()
