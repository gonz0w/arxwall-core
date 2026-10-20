#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent P-R01/1 literal policy-change review author.

Python standard library and inert reviewer-owned data only. Never imports or
executes Go/product/native code, launches a child, opens a socket, reads a
credential or establishes authority. Existing independent fixtures are reused
as input catalogs, never as expected change-review answers. The review formula
below is independently written from policy-change-review.md before Go source.
Product tests consume the retained JSON literals, not this generator.
"""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "change-review-independent.json"
GROUPS = ("zones", "services", "rules", "translations")
DOMAIN = b"arxwall-policy-v1\n"


def canonical(value):
    # Fixed ASCII keys; only bounded integer values. Preserve Unicode bytes,
    # U+2028/U+2029, <>&, quotes/backslashes and explicit trusted JSON null.
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def literal(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def normalized(value):
    value = deepcopy(value)
    for name in ("zones", "services", "translations"):
        value[name].sort(key=lambda row: row["id"])
    for zone in value["zones"]:
        zone["interfaces"].sort()
        zone["networks"].sort()
    for rule in value["rules"]:
        rule["source"]["cidrs"].sort()
        rule["destination"]["cidrs"].sort()
    for translation in value["translations"]:
        if translation["kind"] == "source-nat-ipv4":
            translation["source_cidrs"].sort()
    value["management_path"]["source_cidrs"].sort()
    return value


def revision(raw):
    return "sha256:" + sha256(DOMAIN + raw).hexdigest()


def review(before, after):
    old, new = normalized(before), normalized(after)
    old_bytes, new_bytes = canonical(old), canonical(new)
    result = {"version": 1, "base_revision": revision(old_bytes),
              "candidate_revision": revision(new_bytes)}
    for group in GROUPS:
        old_rows = {row["id"]: row for row in old[group]}
        new_rows = {row["id"]: row for row in new[group]}
        old_positions = {row["id"]: index for index, row in enumerate(old[group])}
        new_positions = {row["id"]: index for index, row in enumerate(new[group])}
        changes = []
        for identity in sorted(old_rows.keys() | new_rows.keys()):
            a, b = old_rows.get(identity), new_rows.get(identity)
            ai, bi = old_positions.get(identity), new_positions.get(identity)
            if a == b and (group != "rules" or ai == bi):
                continue
            entry = {"id": identity, "before": a, "after": b}
            if group == "rules":
                entry.update(before_index=ai, after_index=bi)
            changes.append(entry)
        result[group] = changes
    a, b = old["management_path"], new["management_path"]
    result["management_path"] = None if a == b else {"before": a, "after": b}
    objects = sum(len(doc[group]) for doc in (old, new) for group in GROUPS)
    bound = 512 + len(old_bytes) + len(new_bytes) + 160 * objects
    raw = canonical(result)
    assert len(old_bytes) <= 256 * 1024 and len(new_bytes) <= 256 * 1024
    assert objects <= 1824 and len(raw) <= bound <= 816640 < 1024 * 1024
    replay(old, result, new)
    return result, raw, bound, objects


def replay(base, changes, expected):
    """Separate full-snapshot/position reconstruction, not a product consumer."""
    actual = deepcopy(base)
    for group in GROUPS:
        rows = {row["id"]: row for row in actual[group]}
        positions = {row["id"]: index for index, row in enumerate(actual[group])}
        previous_id = ""
        for item in changes[group]:
            identity = item["id"]
            assert identity > previous_id
            previous_id = identity
            assert rows.get(identity) == item["before"]
            if group == "rules":
                assert positions.get(identity) == item["before_index"]
            if item["after"] is None:
                del rows[identity]
                positions.pop(identity, None)
                if group == "rules":
                    assert item["after_index"] is None
            else:
                assert item["after"]["id"] == identity
                rows[identity] = deepcopy(item["after"])
                if group == "rules":
                    positions[identity] = item["after_index"]
        if group == "rules":
            assert sorted(positions.values()) == list(range(len(rows)))
            actual[group] = [rows[identity] for identity in
                             sorted(rows, key=positions.__getitem__)]
        else:
            actual[group] = [rows[identity] for identity in sorted(rows)]
    management = changes["management_path"]
    if management is not None:
        assert management["before"] == actual["management_path"]
        actual["management_path"] = deepcopy(management["after"])
    assert canonical(actual) == canonical(expected)


def base_policy():
    return {"version": 1, "profile": "openbsd-7.9-routed-static-v1",
        "zones": [
            {"id": "wan", "name": "Transit", "scope": "transit",
             "interfaces": ["em0"], "networks": ["198.51.100.0/24", "2001:db8:2::/64"]},
            {"id": "lan", "name": "Caf\u00e9 <>& \u2028\u2029 \U0001f642 \"q\" \\",
             "scope": "local", "interfaces": ["em2", "em1"],
             "networks": ["2001:db8:1::/64", "192.0.2.0/24"]},
            {"id": "dmz", "name": "DMZ", "scope": "local",
             "interfaces": ["em3"], "networks": ["198.18.0.0/24", "2001:db8:3::/64"]}],
        "services": [
            {"id": "web", "name": "Web", "protocol": "tcp", "ports": [{"first": 443, "last": 443}], "icmp_types": []},
            {"id": "dns", "name": "DNS", "protocol": "udp", "ports": [{"first": 53, "last": 53}], "icmp_types": []},
            {"id": "echo", "name": "Echo zero", "protocol": "icmp", "ports": [], "icmp_types": [0, 8]}],
        "rules": [
            {"id": "allow-first", "name": "First", "enabled": True, "action": "allow", "family": "ipv4",
             "source": {"zone_id": "wan", "cidrs": ["0.0.0.0/0"]},
             "destination": {"zone_id": "lan", "cidrs": ["192.0.2.5/32"]}, "service_id": "web", "log": "none"},
            {"id": "deny-second", "name": "Second", "enabled": True, "action": "deny", "family": "ipv4",
             "source": {"zone_id": "wan", "cidrs": ["0.0.0.0/0"]},
             "destination": {"zone_id": "lan", "cidrs": ["192.0.2.5/32"]}, "service_id": "web", "log": "none"}],
        "translations": [],
        "management_path": {"zone_id": "lan", "family": "ipv4", "source_cidrs": ["192.0.2.11/32", "192.0.2.10/32"],
            "destination_address": "192.0.2.1", "destination_port": 443, "transport_profile": "fresh-authenticated-path-v1"}}


def maximum_policy(rename=False):
    # All collections and interface totals maximal. Disjoint SNAT /32s satisfy
    # the existing source selector constraint; no native binding is implied.
    zid = lambda i: ("q" if rename else "z") + f"{i:02d}"
    sid = lambda i: ("t" if rename else "s") + f"{i:03d}"
    rid = lambda i: ("u" if rename else "r") + f"{i:03d}"
    tid = lambda i: ("v" if rename else "n") + f"{i:03d}"
    value = {"version": 1, "profile": "openbsd-7.9-routed-static-v1",
        "zones": [{"id": zid(i), "name": "Z", "scope": "transit" if i == 15 else "local",
            "interfaces": [f"em{i * 4 + j}" for j in range(4)],
            "networks": ["198.51.100.0/24"] if i == 15 else [f"10.{i}.0.0/16"]} for i in range(16)],
        "services": [{"id": sid(i), "name": "S", "protocol": "tcp",
            "ports": [{"first": 443, "last": 443}], "icmp_types": []} for i in range(256)],
        "rules": [{"id": rid(i), "name": "R", "enabled": i != 511,
            "action": "allow" if i % 2 == 0 else "deny", "family": "ipv4",
            "source": {"zone_id": zid(0), "cidrs": ["10.0.0.1/32"]},
            "destination": {"zone_id": zid(1), "cidrs": ["10.1.0.1/32"]},
            "service_id": sid(i % 256), "log": "bounded" if i % 3 == 0 else "none"} for i in range(512)],
        "translations": [{"id": tid(i), "kind": "source-nat-ipv4", "source_zone_id": zid(0),
            "source_cidrs": [f"10.0.0.{i + 1}/32"], "egress_zone_id": zid(15),
            "translated_address": "198.51.100.10"} for i in range(128)],
        "management_path": {"zone_id": zid(0), "family": "ipv4", "source_cidrs": ["10.0.0.10/32"],
            "destination_address": "10.0.0.254", "destination_port": 65535,
            "transport_profile": "fresh-authenticated-path-v1"}}
    # Maximum range lists on sixteen services leave enough valid retained bytes
    # to reach the exact input cap without exceeding any128-byte display bound.
    for row in value["services"][:16]:
        row["ports"] = [{"first": port, "last": port} for port in range(1, 64, 2)]
    remaining = 256 * 1024 - len(canonical(normalized(value)))
    assert remaining > 0
    for group in ("zones", "services", "rules"):
        for row in value[group]:
            add = min(remaining, 128 - len(row["name"]))
            row["name"] += "x" * add
            remaining -= add
    assert remaining == 0 and len(canonical(normalized(value))) == 256 * 1024
    return value


def build():
    accepted = []
    base = base_policy()

    def add(identity, old, new, notes="", old_raw=None, new_raw=None):
        rendered, raw, bound, count = review(old, new)
        accepted.append({"id": identity, "notes": notes,
            "base_input_json": old_raw if old_raw is not None else literal(old),
            "candidate_input_json": new_raw if new_raw is not None else literal(new),
            "base_revision": rendered["base_revision"], "candidate_revision": rendered["candidate_revision"],
            "expected_export_json": raw.decode("utf-8"), "expected_export_sha256": sha256(raw).hexdigest(),
            "expected_export_byte_length": len(raw),
            "expected_group_counts": {group: len(rendered[group]) for group in GROUPS},
            "expected_management_changed": rendered["management_path"] is not None,
            "expected_conservative_bound": bound, "expected_total_input_objects": count,
            "base_canonical_byte_length": len(canonical(normalized(old))),
            "candidate_canonical_byte_length": len(canonical(normalized(new)))})

    def change(identity, mutate, notes=""):
        new = deepcopy(base)
        mutate(new)
        add(identity, base, new, notes)

    def service(value, identity):
        return next(row for row in value["services"] if row["id"] == identity)

    def zone(value, identity):
        return next(row for row in value["zones"] if row["id"] == identity)

    add("identical-catalogs", base, base, "No-op intent only; no live no-op or authority claim.")
    permutation = deepcopy(base)
    for group in ("zones", "services", "translations"):
        permutation[group].reverse()
    for row in permutation["zones"]:
        row["interfaces"].reverse()
        row["networks"].reverse()
    permutation["management_path"]["source_cidrs"].reverse()
    add("set-and-json-member-permutations", base, permutation,
        "Equivalent source formatting/sets, exact same revisions and review bytes.",
        new_raw=json.dumps(dict(reversed(list(permutation.items()))), ensure_ascii=True, indent=2))
    change("unicode-display-zone-change", lambda p: zone(p, "lan").update(name='e\u0301 <>& \u2028\u2029 \U0001f680 "changed" \\'))
    change("zone-interface-addition", lambda p: zone(p, "dmz")["interfaces"].append("vlan4"))
    change("zone-network-addition", lambda p: zone(p, "dmz")["networks"].append("203.0.113.0/24"))
    change("unused-zone-removal", lambda p: p.update(zones=[row for row in p["zones"] if row["id"] != "dmz"]))
    change("unused-zone-addition", lambda p: p["zones"].append({"id": "lab", "name": "Lab", "scope": "local", "interfaces": ["em9"], "networks": ["10.10.0.0/16"]}))
    change("unused-zone-id-replacement", lambda p: zone(p, "dmz").update(id="dmz-next"))
    def scope_change(p):
        zone(p, "wan")["scope"] = "local"
        for row in p["rules"]:
            row["source"]["cidrs"] = ["198.51.100.0/24"]
    change("zone-scope-and-references", scope_change)
    change("service-display-only", lambda p: service(p, "web").update(name="TLS <>&"))
    change("service-protocol-change", lambda p: service(p, "web").update(protocol="udp"))
    change("service-port-range-change", lambda p: service(p, "web").update(ports=[{"first": 443, "last": 444}]))
    change("service-icmp-type-zero-preserved", lambda p: service(p, "echo").update(icmp_types=[0, 8, 13]))
    change("unused-service-removal", lambda p: p.update(services=[row for row in p["services"] if row["id"] != "dns"]))
    change("unused-service-addition", lambda p: p["services"].append({"id": "ssh", "name": "SSH", "protocol": "tcp", "ports": [{"first": 22, "last": 22}], "icmp_types": []}))
    def service_id(p):
        service(p, "web")["id"] = "web-next"
        for row in p["rules"]:
            row["service_id"] = "web-next"
    change("service-id-replacement-and-references", service_id)
    for identity, key, value in [
        ("rule-name-unicode", "name", "Rule \u00e9 <>& \u2028\u2029 \U0001f642"),
        ("rule-disabled-retained", "enabled", False),
        ("rule-action-change", "action", "deny"),
        ("rule-service-change", "service_id", "echo"),
        ("rule-bounded-logging-retained", "log", "bounded"),
        ("rule-id-is-remove-plus-add", "id", "allow-replacement")]:
        change(identity, lambda p, k=key, v=value: p["rules"][0].update({k: v}))
    change("rule-source-prefix-change", lambda p: p["rules"][0]["source"].update(cidrs=["203.0.113.0/24"]))
    change("rule-source-zone-and-prefix-change", lambda p: p["rules"][0]["source"].update(zone_id="lan", cidrs=["192.0.2.10/32"]))
    change("rule-destination-zone-and-prefix-change", lambda p: p["rules"][0]["destination"].update(zone_id="dmz", cidrs=["198.18.0.5/32"]))
    def ipv6_rule(p):
        p["rules"][0].update(family="ipv6")
        p["rules"][0]["source"]["cidrs"] = ["::/0"]
        p["rules"][0]["destination"]["cidrs"] = ["2001:db8:1::5/128"]
    change("rule-ipv6-family-and-prefixes", ipv6_rule)
    change("rule-order-only-swap", lambda p: p["rules"].reverse())
    def inserted(p, index):
        row = deepcopy(p["rules"][0])
        row.update(id="inserted", name="Inserted", enabled=False, log="bounded")
        p["rules"].insert(index, row)
    change("rule-insert-at-zero-shifts-all", lambda p: inserted(p, 0))
    change("rule-insert-middle-shifts-later", lambda p: inserted(p, 1))
    change("rule-remove-zero-shifts-later", lambda p: p["rules"].pop(0))
    change("rule-remove-last-preserves-zero", lambda p: p["rules"].pop())
    def reordered_and_changed(p):
        p["rules"].reverse()
        p["rules"][1].update(name="Also renamed", enabled=False)
    change("rule-order-and-content-change", reordered_and_changed)
    change("management-address", lambda p: p["management_path"].update(destination_address="192.0.2.254"))
    change("management-port", lambda p: p["management_path"].update(destination_port=65535))
    change("management-source-scope", lambda p: p["management_path"].update(source_cidrs=["192.0.2.0/25"]))
    change("management-zone-source-address", lambda p: p["management_path"].update(zone_id="dmz", source_cidrs=["198.18.0.10/32"], destination_address="198.18.0.1"))
    change("management-ipv6", lambda p: p["management_path"].update(family="ipv6", source_cidrs=["2001:db8:1::10/128"], destination_address="2001:db8:1::1"))
    def source_nat(p):
        p["translations"] = [{"id": "nat", "kind": "source-nat-ipv4", "source_zone_id": "lan",
            "source_cidrs": ["192.0.2.0/24"], "egress_zone_id": "wan", "translated_address": "198.51.100.1"}]
    nat = deepcopy(base)
    source_nat(nat)
    add("source-nat-addition", base, nat)
    add("source-nat-removal", nat, base)
    next_nat = deepcopy(nat)
    next_nat["translations"][0].update(source_cidrs=["192.0.2.0/25"], translated_address="198.51.100.2")
    add("source-nat-full-replacement", nat, next_nat)
    next_nat = deepcopy(nat)
    next_nat["translations"][0]["id"] = "nat-next"
    add("source-nat-id-replacement", nat, next_nat)
    publication = deepcopy(base)
    publication["translations"] = [{"id": "publish", "kind": "publish-ipv4", "ingress_zone_id": "wan",
        "external_address": "198.51.100.1", "external_port": 8443, "protocol": "tcp",
        "target_zone_id": "lan", "target_address": "192.0.2.5", "target_port": 443,
        "access_rule_id": "allow-first"}]
    add("publication-addition", base, publication)
    add("publication-removal", publication, base)
    next_publication = deepcopy(publication)
    next_publication["translations"][0].update(external_address="198.51.100.2", external_port=9443)
    add("publication-original-tuple-change", publication, next_publication)
    next_publication = deepcopy(publication)
    next_publication["translations"][0].update(target_address="192.0.2.6", target_port=8443)
    next_publication["rules"][0]["destination"]["cidrs"] = ["192.0.2.6/32"]
    service(next_publication, "web")["ports"] = [{"first": 8443, "last": 8443}]
    add("publication-target-port-linked-rule-service", publication, next_publication)
    next_publication = deepcopy(publication)
    next_publication["translations"][0].update(protocol="udp")
    service(next_publication, "web")["protocol"] = "udp"
    add("publication-protocol-linked-service", publication, next_publication)
    next_publication = deepcopy(publication)
    next_publication["rules"][0]["id"] = "linked-next"
    next_publication["translations"][0]["access_rule_id"] = "linked-next"
    add("publication-link-and-access-id-change", publication, next_publication)
    next_publication = deepcopy(publication)
    next_publication["translations"][0]["id"] = "publish-next"
    add("publication-id-replacement", publication, next_publication)
    mixed = deepcopy(publication)
    mixed["translations"].extend(deepcopy(nat["translations"]))
    mixed_permuted = deepcopy(mixed)
    mixed_permuted["translations"].reverse()
    add("mixed-snat-publication-set-order-unchanged", mixed, mixed_permuted)
    large, disjoint = maximum_policy(), maximum_policy(True)
    add("maximum-all-collections-exact-256k-noop", large, large,
        "16zones/64interfaces/256services/512rules/128SNAT; exactly262144 source bytes per input; inspection even with log=bounded.")
    add("maximum-disjoint-all-ids-exact-256k", large, disjoint,
        "Both accepted catalogs exactly262144 bytes;1824objects and1824diff entries; full snapshot/position replay, preflight816640.")
    reversed_large = deepcopy(large)
    reversed_large["rules"].reverse()
    add("maximum-512-rule-order-only", large, reversed_large,
        "Every unchanged-content rule moves; positions0and511 retained;512full rule entries.")
    sources = {}
    for filename, key, raw_key, prefix in [
        ("independent.json", "valid", "input_json", "pm01"),
        ("source-nat-independent.json", "accepted", "policy_json", "fs01"),
        ("publication-independent.json", "accepted", "policy_json", "fp01")]:
        source = HERE / filename
        sources[filename] = sha256(source.read_bytes()).hexdigest()
        source_rows = json.loads(source.read_text())[key]
        # Representative literal cross-contract cases; product replay tests also
        # traverse all old accepted inputs without duplicating their large data.
        selected = sorted({0, 1, 2, len(source_rows) // 2})
        for index in selected:
            row = source_rows[index]
            new = json.loads(row[raw_key])
            add(f"replay-{prefix}-{index:02d}-{row['id']}", base, new,
                "Existing independently authored accepted Candidate input; new change bytes computed solely by this oracle.", new_raw=row[raw_key])
    rejected = []
    for a, b in [("nil", "valid"), ("zero", "valid"), ("valid", "nil"),
                 ("valid", "zero"), ("nil", "nil"), ("zero", "zero")]:
        rejected.append({"id": f"unavailable-{a}-{b}", "base_kind": a, "candidate_kind": b,
            "base_input_json": literal(base) if a == "valid" else "",
            "candidate_input_json": literal(base) if b == "valid" else "",
            "expected_error": "ErrInput", "expected_review": None})
    helper_bounds = []
    def bound_case(identity, old_bytes, new_bytes, count, accept):
        helper_bounds.append({"id": identity, "base_bytes": old_bytes, "candidate_bytes": new_bytes,
            "objects": count, "expected_ok": accept,
            "expected_bound": 512 + old_bytes + new_bytes + 160 * count if accept else 0,
            "scope": "Synthetic private helper arithmetic; unreachable large/negative public Candidates."})
    bound_case("empty-helper", 0, 0, 0, True)
    bound_case("reachable-two-maximum-catalogs", 262144, 262144, 1824, True)
    bound_case("exact-one-mib-helper", 1048576 - 512, 0, 0, True)
    bound_case("one-mib-plus-one-helper", 1048576 - 511, 0, 0, False)
    bound_case("max-objects", 0, 0, 1824, True)
    bound_case("objects-plus-one", 0, 0, 1825, False)
    for identity, a, b, count in [
        ("negative-base", -1, 0, 0), ("negative-candidate", 0, -1, 0),
        ("negative-count", 0, 0, -1), ("sum-overflow-base", 9223372036854775807, 1, 0),
        ("sum-overflow-candidate", 1, 9223372036854775807, 0),
        ("count-overflow", 0, 0, 9223372036854775807)]:
        bound_case(identity, a, b, count, False)
    assert accepted[0]["expected_export_json"] == accepted[1]["expected_export_json"]
    max_row = next(row for row in accepted if row["id"] == "maximum-disjoint-all-ids-exact-256k")
    assert max_row["expected_total_input_objects"] == 1824
    assert sum(max_row["expected_group_counts"].values()) == 1824
    assert max_row["expected_conservative_bound"] == 816640
    return {"schema": "independent-arxwall-policy-change-review-v1", "model": "P-R01/1",
        "provenance": {"oracle_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
            "design_sha256": sha256((HERE.parents[2] / "docs/milestones/M2/policy-change-review.md").read_bytes()).hexdigest(),
            "source_fixture_sha256": sources,
            "authority": "Supplied intent diff only; no current/observed/native/permission/activation/effective-exposure proof.",
            "implementation": "Independent Python standard library; no Go/product import or invocation."},
        "accepted": accepted, "rejected": rejected, "synthetic_helper_bounds": helper_bounds}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare generated inert literals against retained fixture without writing.")
    args = parser.parse_args()
    result = build()
    raw = (json.dumps(result, ensure_ascii=True, indent=2) + "\n").encode()
    if args.check:
        if OUT.read_bytes() != raw:
            raise SystemExit("Independent change-review fixture drift")
    else:
        OUT.write_bytes(raw)
    print(json.dumps({"artifact": str(OUT), "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
        "accepted": len(result["accepted"]), "rejected": len(result["rejected"]),
        "synthetic_helper_bounds": len(result["synthetic_helper_bounds"]), "check": args.check}))


if __name__ == "__main__":
    main()
