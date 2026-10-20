#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent F-S01/1 inert-data oracle and literal fixture author.

Common F-L01 formulas are carried forward from the reviewer-authored standalone
filter-oracle.py at base6c7ebd4, not derived from Go product code. This new file is
self-contained and never invokes/imports that earlier oracle or its expected JSON.

Only Python's standard library is used. This file never imports/executes the Go
product, pfctl, a native fixture, a network client, or an existing expected-value
generator. Decisions on refused examples are explicit reviewer judgments. The
accepted examples calculate specified bytes independently with ipaddress/JSON.
Product tests must read the retained JSON literals; they must not run this file.
The packet matrix is source-design reasoning, not a native PF simulation/proof.
"""

import argparse
from copy import deepcopy
from hashlib import sha256
import ipaddress as ip
import json
from pathlib import Path


PROFILE = "openbsd-7.9-routed-static-snat-v1"
FILTER_PROFILE = "openbsd-7.9-routed-static-filter-v1"
OUT = Path(__file__).with_name("source-nat-independent.json")
GAPS = [
    "Topology facts are declared, not native observations.",
    "Native syntax, flow, state and resource qualification is unrun.",
    "Stock PF related-state/ND/MLD semantics; stronger controls are deferred in Core #97.",
    "Only explicit static IPv4 TCP/UDP source NAT is supported; publication and bounded logging are unsupported.",
    "Plan, verifier, activation and recovery authority are unavailable.",
    "PF text alone does not establish effective traffic or exposure.",
]
OPTIONS = [
    "set block-policy drop",
    "set ruleset-optimization none",
    "set state-policy if-bound",
    "set reassemble yes",
    "set limit { states 10000, frags 1024 }",
    "set timeout frag 30",
    "set skip on lo0",
]
RESTRICTED = [ip.ip_network(s) for s in [
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
    "240.0.0.0/4", "::/96", "::ffff:0:0/96", "fe80::/10", "fec0::/10",
    "ff00::/8",
]]
LL = ip.ip_network("fe80::/10")
DAD = ip.ip_network("::/128")
ALL_NODES = ip.ip_network("ff02::1/128")
SOLICITED = ip.ip_network("ff02::1:ff00:0/104")


def canonical(obj):
    # All object keys are fixed ASCII and every number is a bounded integer.
    # No Unicode normalization or HTML escaping; valid display text is retained.
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def input_json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def identity(raw, domain=b""):
    return "sha256:" + sha256(domain + raw).hexdigest()


def normalized_policy(policy):
    p = deepcopy(policy)
    for key in ("zones", "services", "translations"):
        p[key].sort(key=lambda x: x["id"])
    for z in p["zones"]:
        z["interfaces"].sort()
        z["networks"].sort()
    for r in p["rules"]:
        r["source"]["cidrs"].sort()
        r["destination"]["cidrs"].sort()
    for t in p["translations"]:
        t["source_cidrs"].sort()
    p["management_path"]["source_cidrs"].sort()
    return p


def normalized_facts(facts):
    f = deepcopy(facts)
    f["interfaces"].sort(key=lambda x: x["name"])
    for i in f["interfaces"]:
        i["addresses"].sort()
    f["routes"].sort(key=lambda x: (x["prefix"], x["interface"]))
    f["protected_prefixes"].sort()
    f["additional_gateway_addresses"].sort()
    return f


def networks(strings):
    return [ip.ip_network(s) for s in strings]


def host(address):
    a = ip.ip_address(address)
    return ip.ip_network((a, a.max_prefixlen))


def minimal(items):
    # collapse_addresses independently removes duplicates/contained blocks and
    # joins only adjacent aligned prefixes; it never invents additional hosts.
    result = []
    items = list(items)
    for family in (4, 6):
        result.extend(ip.collapse_addresses(n for n in items if n.version == family))
    assert len(result) <= 4096, "reviewer fixture exceeds intermediate profile"
    return sorted(result, key=str)


def exclude(items, removed):
    current = minimal(items)
    for cut in minimal(removed):
        nxt = []
        for n in current:
            if n.version != cut.version or not n.overlaps(cut):
                nxt.append(n)
            elif n.subnet_of(cut):
                pass
            else:
                assert cut.subnet_of(n)
                nxt.extend(n.address_exclude(cut))
        current = minimal(nxt)
    return current


def strings(items):
    return [str(x) for x in items]


def restricted(address):
    return any(address.version == n.version and address in n for n in RESTRICTED)


def route_check(prefixes, interface, routes):
    for p in prefixes:
        containers = [(r, name) for r, name in routes
                      if r.version == p.version and p.subnet_of(r)]
        assert containers, ("missing route in accepted vector", p)
        best = max(containers, key=lambda x: x[0].prefixlen)
        assert best[1] == interface, ("wrong route in accepted vector", p, best)
        for r, name in routes:
            assert not (r.version == p.version and r.prefixlen > best[0].prefixlen
                        and r.overlaps(p) and name != interface), (p, r, name)


def assert_accepted_inputs(policy, facts):
    # This is fixture-author sanity, not a complete admission implementation.
    # P-M01 itself is separately tested by its own independent literal catalog.
    assert set(policy) == {"version", "profile", "zones", "services", "rules",
                           "translations", "management_path"}
    assert policy["version"] == 1
    assert policy["profile"] == "openbsd-7.9-routed-static-v1"
    assert len(policy["translations"]) <= 128
    assert len(canonical(policy)) <= 256 * 1024
    zones = {z["id"]: z for z in policy["zones"]}
    assert len(zones) == len(policy["zones"]) <= 16
    assert sum(z["scope"] == "transit" for z in zones.values()) <= 1
    interfaces = {i["name"]: i for i in facts["interfaces"]}
    assert len(interfaces) == len(zones) == len(facts["interfaces"])
    assert set(facts) == {"version", "profile", "routing_domain", "management_zone_id",
                          "interfaces", "routes", "protected_prefixes",
                          "additional_gateway_addresses"}
    assert facts["version"] == 1 and facts["profile"] == "declared-static-v1"
    assert facts["routing_domain"] == 0
    assert len({i["index"] for i in interfaces.values()}) == len(interfaces)
    all_addresses = set()
    subnet_edges = []
    for z in zones.values():
        assert len(z["interfaces"]) == 1 and z["interfaces"][0] != "lo0"
        i = interfaces[z["interfaces"][0]]
        assert 1 <= i["index"] <= 4294967295
        assert 1 <= len(i["addresses"]) <= 16
        assert len(set(i["addresses"])) == len(i["addresses"])
        ordinary = 0
        for s in i["addresses"]:
            a = ip.ip_interface(s)
            assert str(a) == s and a.ip not in all_addresses
            all_addresses.add(a.ip)
            if a.version == 6 and a.ip.is_link_local:
                assert a.network.subnet_of(LL)
            else:
                ordinary += 1
                assert not restricted(a.ip)
                assert any(a.version == n.version and a.network.subnet_of(n)
                           for n in networks(z["networks"]))
            if a.version == 4 and a.network.prefixlen <= 30:
                subnet_edges.extend([a.network.network_address,
                                     a.network.broadcast_address])
        assert ordinary
        if any(n.version == 6 for n in networks(z["networks"])):
            assert any(a.version == 6 and a.ip.is_link_local
                       for a in map(ip.ip_interface, i["addresses"]))
    for a in all_addresses:
        assert a not in subnet_edges
    for s in facts["additional_gateway_addresses"]:
        a = ip.ip_address(s)
        assert str(a) == s and not restricted(a) and a not in subnet_edges
    assert len(facts["routes"]) <= 256
    assert len({r["prefix"] for r in facts["routes"]}) == len(facts["routes"])
    for r in facts["routes"]:
        assert str(ip.ip_network(r["prefix"])) == r["prefix"]
        assert r["interface"] in interfaces
    mg = policy["management_path"]
    assert mg["zone_id"] == facts["management_zone_id"]
    assert zones[mg["zone_id"]]["scope"] == "local"
    owner = interfaces[zones[mg["zone_id"]]["interfaces"][0]]
    assert ip.ip_address(mg["destination_address"]) in {
        ip.ip_interface(a).ip for a in owner["addresses"]}
    assert not restricted(ip.ip_address(mg["destination_address"]))
    services = {s["id"]: s for s in policy["services"]}
    assert len(services) == len(policy["services"]) <= 256
    for r in policy["rules"]:
        assert r["source"]["zone_id"] != r["destination"]["zone_id"]
        assert r["log"] == "none"
        for side in ("source", "destination"):
            z = zones[r[side]["zone_id"]]
            for n in networks(r[side]["cidrs"]):
                assert n.version == (4 if r["family"] == "ipv4" else 6)
                assert z["scope"] == "transit" or any(
                    n.version == zn.version and n.subnet_of(zn)
                    for zn in networks(z["networks"]))
        s = services[r["service_id"]]
        assert s["protocol"] in ("tcp", "udp", "icmp", "icmp6")
        if s["protocol"] in ("icmp", "icmp6"):
            assert s["icmp_types"] == [8 if s["protocol"] == "icmp" else 128]


def compile_expected(policy, facts, source_nat=True):
    """Calculate accepted inert examples from the independently frozen contract."""
    assert_accepted_inputs(policy, facts)
    p, f = normalized_policy(policy), normalized_facts(facts)
    zones = {z["id"]: z for z in p["zones"]}
    services = {s["id"]: s for s in p["services"]}
    interfaces = {i["name"]: i for i in f["interfaces"]}
    routes = [(ip.ip_network(r["prefix"]), r["interface"]) for r in f["routes"]]
    ips = [ip.ip_interface(a) for i in f["interfaces"] for a in i["addresses"]]
    gateways = minimal([host(a.ip) for a in ips] +
                       [host(a) for a in f["additional_gateway_addresses"]])
    edges = []
    for a in ips:
        if a.version == 4 and a.network.prefixlen <= 30:
            edges += [host(a.network.network_address), host(a.network.broadcast_address)]
    routed_exclusions = minimal(RESTRICTED + edges + gateways)
    local_networks = [n for z in p["zones"] if z["scope"] == "local"
                      for n in networks(z["networks"])]
    transit_source = minimal(local_networks + networks(f["protected_prefixes"]))
    if not source_nat:
        assert p["translations"] == []
    translations, targets = [], {}
    group_selectors = {}
    for t in p["translations"]:
        assert set(t) == {"id", "kind", "source_zone_id", "source_cidrs",
                          "egress_zone_id", "translated_address"}
        assert t["kind"] == "source-nat-ipv4"
        assert t["id"] not in targets
        sz, dz = zones[t["source_zone_id"]], zones[t["egress_zone_id"]]
        assert sz["scope"] == "local" and dz["scope"] == "transit"
        assert 1 <= len(t["source_cidrs"]) <= 64
        ns = networks(t["source_cidrs"])
        assert all(n.version == 4 and str(n) == s for n, s in zip(ns, t["source_cidrs"]))
        assert all(any(n.subnet_of(z) for z in networks(sz["networks"]) if z.version == 4) for n in ns)
        key = (t["source_zone_id"], t["egress_zone_id"])
        group_selectors.setdefault(key, []).extend(ns)
        addr = ip.ip_address(t["translated_address"])
        assert addr.version == 4 and str(addr) == t["translated_address"] and not restricted(addr)
        assert addr in {ip.ip_interface(a).ip for a in interfaces[dz["interfaces"][0]]["addresses"]}
        effective = exclude(ns, routed_exclusions)
        assert effective
        route_check(effective, sz["interfaces"][0], routes)
        row = {"intent": deepcopy(t), "source_cidrs": strings(effective),
               "disposition": "no_authorized_allow", "native_rule_count": 0, "labels": []}
        translations.append(row)
        targets[t["id"]] = (row, effective)
    for ns in group_selectors.values():
        ordered = sorted(ns, key=lambda n: (int(n.network_address), n.prefixlen))
        assert all(not a.overlaps(b) for a, b in zip(ordered, ordered[1:]))
    tables = {"arx_gateway": gateways}
    if any(z["scope"] == "transit" for z in p["zones"]):
        tables["arx_transit_source"] = transit_source
    bindings = []
    for ordinal, z in enumerate(p["zones"]):
        prefix = f"arx_z{ordinal:02d}"
        i = interfaces[z["interfaces"][0]]
        bindings.append({"id": z["id"], "name": z["name"],
                         "interface": i["name"], "index": i["index"],
                         "table_prefix": prefix})
        if z["scope"] == "local":
            tables[prefix + "_source"] = minimal(networks(z["networks"]) + [LL])
        own6 = [host(ip.ip_interface(a).ip) for a in i["addresses"]
                if ip.ip_interface(a).version == 6]
        if own6:
            zn6 = [n for n in networks(z["networks"]) if n.version == 6]
            tables[prefix + "_ndi_src"] = minimal(zn6 + [LL, DAD])
            tables[prefix + "_ndi_dst"] = minimal(own6 + [ALL_NODES, SOLICITED])
            tables[prefix + "_ndo_src"] = minimal(own6 + [DAD])
            tables[prefix + "_ndo_dst"] = minimal(zn6 + [LL, ALL_NODES, SOLICITED])
    assert len(tables) <= 128
    assert all(len(name.encode("ascii")) < 32 for name in tables)
    header = "# Arxwall F-S01/1 declared-static source-NAT preview" if source_nat else "# Arxwall F-L01/1 declared-static filter preview"
    lines = [header] + OPTIONS[:]
    for name, entries in sorted(tables.items()):
        assert entries
        lines.append(f"table <{name}> const {{ {', '.join(strings(entries))} }}")
    rules = []

    def emit(line):
        assert "\n" not in line and len(line.encode("utf-8")) < 1024 * 1024
        rules.append(line)

    for family, number in (("inet", 4), ("inet6", 6)):
        emit(f'block in quick {family} from <arx_gateway> to any label "arx_gateway_source{number}"')
    for b in bindings:
        prefix, name = b["table_prefix"], b["interface"]
        if prefix + "_ndi_src" not in tables:
            continue
        for direction, key in (("in", "ndi"), ("out", "ndo")):
            for typ in (135, 136):
                emit(f'pass {direction} quick on "{name}" inet6 proto icmp6 '
                     f'from <{prefix}_{key}_src> to <{prefix}_{key}_dst> '
                     f'icmp6-type {typ} code 0 no state label "{prefix}_nd_{direction}_{typ}"')
        for direction, types in (("in", (130, 131, 132, 143)), ("out", (131, 132, 143))):
            for typ in types:
                emit(f'pass {direction} quick on "{name}" inet6 proto icmp6 '
                     f'from fe80::/10 to ff02::/16 icmp6-type {typ} code 0 '
                     f'no state label "{prefix}_mld_{direction}_{typ}"')
    for b in bindings:
        z, name, prefix = zones[b["id"]], b["interface"], b["table_prefix"]
        for family, number in (("inet", 4), ("inet6", 6)):
            if z["scope"] == "local":
                selector, label = f"! <{prefix}_source>", f"{prefix}_source{number}"
            else:
                selector, label = "<arx_transit_source>", f"{prefix}_transit{number}"
            emit(f'block in quick on "{name}" {family} from {selector} to any label "{label}"')
    mg = p["management_path"]
    mg_sources = exclude(networks(mg["source_cidrs"]), routed_exclusions)
    assert mg_sources
    mi = zones[mg["zone_id"]]["interfaces"][0]
    route_check(mg_sources, mi, routes)
    family = "inet" if mg["family"] == "ipv4" else "inet6"
    for ordinal, src in enumerate(mg_sources):
        emit(f'pass in quick on "{mi}" {family} proto tcp from {src} '
             f'to {mg["destination_address"]} port {mg["destination_port"]} '
             f'flags S/SA keep state (if-bound) label "arx_management_{ordinal}"')
    for family, number in (("inet", 4), ("inet6", 6)):
        emit(f'block quick {family} from any to <arx_gateway> label "arx_gateway_destination{number}"')
    reviews = []
    for r in p["rules"]:
        service = services[r["service_id"]]
        row = {"intent": deepcopy(r), "service": deepcopy(service),
               "source_cidrs": [], "destination_cidrs": [],
               "disposition": "disabled", "native_rule_count": 0, "labels": []}
        if source_nat:
            row["source_nat_fragments"] = []
        if not r["enabled"]:
            reviews.append(row)
            continue
        lowered = []
        for side in ("source", "destination"):
            z = zones[r[side]["zone_id"]]
            removed = routed_exclusions[:]
            if z["scope"] == "transit":
                removed += transit_source
            result = exclude(networks(r[side]["cidrs"]), removed)
            route_check(result, z["interfaces"][0], routes)
            row[side + "_cidrs"] = strings(result)
            lowered.append(result)
        if not all(lowered):
            row["disposition"] = "empty"
            reviews.append(row)
            continue
        row["disposition"] = "emitted"
        proto = service["protocol"]
        family = "inet" if r["family"] == "ipv4" else "inet6"
        si = zones[r["source"]["zone_id"]]["interfaces"][0]
        di = zones[r["destination"]["zone_id"]]["interfaces"][0]
        mapped = r["id"].replace("-", "_")
        tag = "arx_r_" + mapped
        choices = service["ports"] if proto in ("tcp", "udp") else service["icmp_types"]
        fragments = []
        if source_nat and r["action"] == "allow":
            selected = []
            if r["family"] == "ipv4":
                for tr in translations:
                    t = tr["intent"]
                    if t["source_zone_id"] != r["source"]["zone_id"] or t["egress_zone_id"] != r["destination"]["zone_id"]:
                        continue
                    eff = targets[t["id"]][1]
                    part = minimal(a if a.subnet_of(b) else b
                                   for a in lowered[0] for b in eff
                                   if a.version == b.version and a.overlaps(b))
                    if part:
                        assert proto in ("tcp", "udp"), "selected ICMP accepted by fixture author"
                        selected.extend(part)
                        fragments.extend((n, t["id"], t["translated_address"]) for n in part)
            fragments.extend((n, "", "") for n in exclude(lowered[0], selected))
            fragments.sort(key=lambda x: str(x[0]))
            assert len(fragments) <= 4096
            assert minimal(n for n, _, _ in fragments) == lowered[0]
            assert all(not a.overlaps(b) for j, (a, _, _) in enumerate(fragments)
                       for b, _, _ in fragments[j + 1:] if a.version == b.version)
            row["source_nat_fragments"] = [
                {"source_cidr": str(n), "translation_id": tid, "translated_address": addr}
                for n, tid, addr in fragments]
        else:
            fragments = [(n, "", "") for n in lowered[0]]
        ordinal = 0
        for src, translation_id, translated_address in fragments:
            for dst in lowered[1]:
                for choice in choices:
                    selectors = f'{family} proto {proto} from {src} to {dst}'
                    if proto in ("tcp", "udp"):
                        port = str(choice["first"])
                        if choice["last"] != choice["first"]:
                            port += ":" + str(choice["last"])
                        selectors += " port " + port
                    else:
                        key = "icmp-type" if proto == "icmp" else "icmp6-type"
                        selectors += f" {key} {choice} code 0"
                    if r["action"] == "deny":
                        label = f"{tag}_d_{ordinal}"
                        emit(f'block in quick on "{si}" {selectors} label "{label}"')
                        row["labels"].append(label)
                    else:
                        state = (" flags S/SA" if proto == "tcp" else "") + " keep state (if-bound)"
                        li, lo = f"{tag}_i_{ordinal}", f"{tag}_o_{ordinal}"
                        emit(f'pass in quick on "{si}" {selectors}{state} tag "{tag}" label "{li}"')
                        nat = f" nat-to {translated_address}" if translation_id else ""
                        emit(f'pass out quick on "{di}" {selectors}{state} tagged "{tag}" '
                             f'received-on "{si}"{nat} label "{lo}"')
                        if translation_id:
                            tr = targets[translation_id][0]
                            tr["labels"].append(lo)
                            tr["native_rule_count"] += 1
                            tr["disposition"] = "emitted"
                        row["labels"].extend([li, lo])
                    ordinal += 1
        row["native_rule_count"] = len(row["labels"])
        assert all(len(s.encode("ascii")) < 64 for s in row["labels"])
        reviews.append(row)
    emit('block quick all label "arx_default"')
    assert len(rules) <= 4096, "accepted fixture native-rule bound"
    pf = ("\n".join(lines + rules) + "\n").encode("utf-8")
    assert len(pf) <= 1024 * 1024
    gaps = GAPS[:]
    if not source_nat:
        gaps[3] = "NAT/publication and bounded logging are unsupported."
    meta = {"version": 1, "compiler_profile": PROFILE if source_nat else FILTER_PROFILE,
            "policy_revision": identity(canonical(p), b"arxwall-policy-v1\n"),
            "facts_revision": identity(canonical(f), b"arxwall-filter-facts-v1\n"),
            "pf_sha256": identity(pf), "native_rule_count": len(rules),
            "zone_bindings": bindings,
            "management": {"intent": deepcopy(mg), "source_cidrs": strings(mg_sources)},
            "rules": reviews, "coverage_gaps": gaps}
    if source_nat:
        meta["translations"] = translations
    raw = canonical(meta)
    assert len(raw) <= 2 * 1024 * 1024
    return {"candidate_canonical_utf8": canonical(p).decode("utf-8"),
            "candidate_canonical_hex": canonical(p).hex(),
            "candidate_canonical_byte_length": len(canonical(p)),
            "review_sha256": identity(raw),
            "policy_revision": meta["policy_revision"], "facts_revision": meta["facts_revision"],
            "pf_utf8": pf.decode("utf-8"), "pf_sha256": meta["pf_sha256"],
            "pf_byte_length": len(pf), "native_rule_count": len(rules),
            "table_count": len(tables), "canonical_utf8": raw.decode("utf-8"),
            "canonical_hex": raw.hex(), "canonical_byte_length": len(raw)}


def base():
    p = {"version": 1, "profile": "openbsd-7.9-routed-static-v1", "zones": [
        {"id": "lan", "name": "Trusted LAN", "scope": "local", "interfaces": ["em1"],
         "networks": ["192.0.2.0/24", "2001:db8:1::/64"]},
        {"id": "wan", "name": "Transit", "scope": "transit", "interfaces": ["em0"],
         "networks": ["198.51.100.0/24", "2001:db8:2::/64"]}],
        "services": [{"id": "web", "name": "HTTPS", "protocol": "tcp",
                      "ports": [{"first": 443, "last": 443}], "icmp_types": []}],
        "rules": [{"id": "lan-web", "name": "Explicit outbound HTTPS", "enabled": True,
                   "action": "allow", "family": "ipv4",
                   "source": {"zone_id": "lan", "cidrs": ["192.0.2.0/24"]},
                   "destination": {"zone_id": "wan", "cidrs": ["203.0.113.0/24"]},
                   "service_id": "web", "log": "none"}], "translations": [],
        "management_path": {"zone_id": "lan", "family": "ipv4",
                            "source_cidrs": ["192.0.2.10/32", "192.0.2.11/32"],
                            "destination_address": "192.0.2.1", "destination_port": 443,
                            "transport_profile": "fresh-authenticated-path-v1"}}
    f = {"version": 1, "profile": "declared-static-v1", "routing_domain": 0,
         "management_zone_id": "lan", "interfaces": [
             {"name": "em1", "index": 2, "addresses": ["192.0.2.1/24", "2001:db8:1::1/64", "fe80::1/64"]},
             {"name": "em0", "index": 1, "addresses": ["198.51.100.1/24", "2001:db8:2::1/64", "fe80::2/64"]}],
         "routes": [{"prefix": "0.0.0.0/0", "interface": "em0"},
                    {"prefix": "::/0", "interface": "em0"},
                    {"prefix": "192.0.2.0/24", "interface": "em1"},
                    {"prefix": "2001:db8:1::/64", "interface": "em1"}],
         "protected_prefixes": ["203.0.113.128/25", "2001:db8:feed::/48"],
         "additional_gateway_addresses": ["192.0.2.254", "2001:db8:1::fffe"]}
    return p, f


def v4_only(p, f):
    for z in p["zones"]:
        z["networks"] = [s for s in z["networks"] if ":" not in s]
    for i in f["interfaces"]:
        i["addresses"] = [s for s in i["addresses"] if ":" not in s]
    f["routes"] = [r for r in f["routes"] if ":" not in r["prefix"]]
    f["protected_prefixes"] = [s for s in f["protected_prefixes"] if ":" not in s]
    f["additional_gateway_addresses"] = [s for s in f["additional_gateway_addresses"] if ":" not in s]


def source_rule(p, src_zone, src, dst_zone, dst, family="ipv4"):
    r = p["rules"][0]
    r.update(family=family)
    r["source"] = {"zone_id": src_zone, "cidrs": src}
    r["destination"] = {"zone_id": dst_zone, "cidrs": dst}



def snat(p, source=None, identity_value="outbound", address="198.51.100.1", source_zone="lan"):
    t = {"id": identity_value, "kind": "source-nat-ipv4", "source_zone_id": source_zone,
         "source_cidrs": source or ["192.0.2.0/24"], "egress_zone_id": "wan",
         "translated_address": address}
    p["translations"].append(t)
    return t


def accepted(case_id, p, f, note):
    expected = compile_expected(p, f)
    result = {"id": case_id, "policy_json": input_json(p), "facts_json": input_json(f),
              "notes": note, "expected": expected}
    if p["translations"]:
        result["filter_expected_error"] = "ErrUnsupported"
    else:
        result["filter_expected"] = compile_expected(p, f, False)
    assert len(result["policy_json"].encode()) <= 256 * 1024
    assert len(result["facts_json"].encode()) <= 64 * 1024
    return result


def refused(case_id, p, f, error, stage, note, raw_policy=None):
    return {"id": case_id, "policy_json": input_json(p) if raw_policy is None else raw_policy,
            "facts_json": input_json(f), "expected_error": error,
            "expected_stage": stage, "expected_output": None, "notes": note}


def add_dmz(p, f):
    p["zones"].append({"id": "dmz", "name": "Internal DMZ", "scope": "local",
                       "interfaces": ["em2"], "networks": ["198.18.0.0/24"]})
    f["interfaces"].append({"name": "em2", "index": 3, "addresses": ["198.18.0.1/24"]})
    f["routes"].append({"prefix": "198.18.0.0/24", "interface": "em2"})


def native_boundary(plus_one=False):
    p, f = base()
    snat(p)
    p["management_path"]["source_cidrs"] = ["192.0.2.10/32", "192.0.2.12/32"]
    p["services"] = [{"id": "many", "name": "32 scalar ports", "protocol": "tcp",
                      "ports": [{"first": 1000 + 2 * i, "last": 1000 + 2 * i} for i in range(32)], "icmp_types": []},
                     {"id": "few", "name": "15 scalar ports", "protocol": "tcp",
                      "ports": [{"first": 2000 + 2 * i, "last": 2000 + 2 * i} for i in range(15)], "icmp_types": []},
                     {"id": "one", "name": "Deny scalar", "protocol": "tcp", "ports": [{"first": 443, "last": 443}], "icmp_types": []}]
    original = p["rules"][0]
    original["destination"]["cidrs"] = ["203.0.113.10/32"]
    deny = deepcopy(original); deny.update(id="first-deny", action="deny", service_id="one")
    deny["source"]["cidrs"] = ["192.0.2.200/32"]
    many = deepcopy(original); many.update(id="many-pairs", service_id="many")
    many["source"]["cidrs"] = [f"192.0.2.{2 + 2 * i}/32" for i in range(63)]
    few = deepcopy(original); few.update(id="few-pairs", service_id="few")
    few["source"]["cidrs"] = ["192.0.2.128/32"]
    p["rules"] = [deny, many, few]
    if plus_one:
        second = deepcopy(deny); second["id"] = "second-deny"
        p["rules"].insert(1, second)
    return p, f


def permission_proof(row):
    meta = json.loads(row["expected"]["canonical_utf8"])
    reports = []
    for rule in meta["rules"]:
        fragments = rule["source_nat_fragments"]
        if rule["intent"]["action"] == "allow" and rule["disposition"] == "emitted":
            source = networks(rule["source_cidrs"])
            actual = networks(x["source_cidr"] for x in fragments)
            assert minimal(actual) == minimal(source)
            assert all(not a.overlaps(b) for i, a in enumerate(actual) for b in actual[i + 1:] if a.version == b.version)
            pairs = len(actual) * len(rule["destination_cidrs"]) * (len(rule["service"]["ports"]) or len(rule["service"]["icmp_types"]))
            assert pairs * 2 == rule["native_rule_count"]
            reports.append({"rule_id": rule["intent"]["id"], "source_union_cidrs": strings(minimal(actual)),
                            "fragments_disjoint": True, "union_equals_original": True,
                            "original_destinations_and_service_preserved": True,
                            "ingress_egress_pairs": pairs,
                            "translated_egress_rules": sum(1 for label in rule["labels"] if any(label in tr["labels"] for tr in meta["translations"]))})
        else:
            assert fragments == []
    lines = row["expected"]["pf_utf8"].splitlines()
    translated_lines = [s for s in lines if " nat-to " in s]
    assert all(s.startswith("pass out quick ") and ' tagged "arx_r_' in s and ' received-on "' in s for s in translated_lines)
    assert len(translated_lines) == sum(t["native_rule_count"] for t in meta["translations"])
    return {"case_id": row["id"], "rules": reports, "nat_on_authorized_egress_only": True,
            "no_independent_match_phase": not any(s.startswith("match ") for s in lines),
            "permission_union_preserved": True, "scope": "inert mathematical/source-contract oracle, not native PF simulation"}


def fixtures():
    yes, no = [], []
    def add(case, p, f, note): yes.append(accepted(case, p, f, note))
    p, f = base(); add("empty-translations-compatibility", p, f, "Distinct F-S01 profile/header/report; included independent byte-exact F-L01 baseline expectations.")
    p, f = base(); snat(p); add("full-static-snat", p, f, "All effective authorized IPv4 sources translated; gateway/network/broadcast sources excluded; dual-stack controls retained.")
    p, f = base(); snat(p, ["192.0.2.128/25"]); add("partial-source-with-remainder", p, f, "Exhaustive source partition: only upper half translated; exact lower-half effective remainder unchanged.")
    p, f = base(); f["interfaces"][1]["addresses"].append("198.51.100.2/24"); snat(p, ["192.0.2.0/25"], "low", "198.51.100.1"); snat(p, ["192.0.2.128/25"], "high", "198.51.100.2"); add("two-adjacent-identities", p, f, "Adjacent raw selectors are disjoint and remain separate identities/addresses; no common quick pass skips the second mapping.")
    baseline = deepcopy(yes[-1])
    p["translations"].reverse(); p["zones"].reverse(); f["interfaces"].reverse(); f["routes"].reverse()
    add("two-adjacent-permutation", p, f, "Set permutations produce identical Candidate/PF/review to two-adjacent-identities.")
    assert yes[-1]["expected"] == baseline["expected"]
    p, f = base(); snat(p, ["192.0.2.0/25"]); p["services"][0].update(protocol="udp", ports=[{"first": 53, "last": 53}, {"first": 1000, "last": 1004}]); p["rules"][0]["destination"]["cidrs"] = ["203.0.113.10/32", "203.0.113.20/32"]
    add("udp-ports-destinations", p, f, "Scalar port range and two destinations; translated and remainder pairs preserve selectors.")
    p, f = base(); snat(p); deny = deepcopy(p["rules"][0]); deny.update(id="deny-first", action="deny"); deny["source"]["cidrs"] = ["192.0.2.10/32"]; p["rules"].insert(0, deny)
    add("deny-before-allow", p, f, "Earlier overlapping deny stays before all later SNAT-bearing allows; translation adds no permission.")
    p["rules"].reverse(); add("allow-before-deny", p, f, "Semantic access order remains different; no priority guessed from IDs.")
    assert yes[-1]["expected"]["pf_utf8"] != yes[-2]["expected"]["pf_utf8"]
    p, f = base(); snat(p); p["zones"][0]["name"] = "Caf\u00e9 <>& \u2028\u2029 \U0001f642"; p["rules"][0]["name"] = "\"display\\only\""
    add("unicode-display-fidelity", p, f, "Exact valid Unicode in Candidate/review; never in PF; ASCII outer fixture escaping changes no decoded values.")
    assert yes[-1]["expected"]["pf_utf8"] == yes[1]["expected"]["pf_utf8"]
    p, f = base(); snat(p, identity_value="renamed-source"); add("translation-identity-change", p, f, "Translation identity changes revision/review but not permission or native tuple output.")
    assert yes[-1]["expected"]["pf_utf8"] == yes[1]["expected"]["pf_utf8"]
    p, f = base(); snat(p); f["interfaces"][1]["addresses"].append("198.51.100.2/24"); p["translations"][0]["translated_address"] = "198.51.100.2"
    add("translated-address-change", p, f, "Another declared egress host changes explicit nat-to and bound revisions.")
    p, f = base(); snat(p); p["rules"][0]["enabled"] = False; add("disabled-allow-dormant-snat", p, f, "No user pass/NAT; translation retained as no_authorized_allow.")
    p, f = base(); snat(p); p["rules"] = []; add("no-access-dormant-snat", p, f, "Translation alone never generates permission or a listener; its source route remains validated.")
    p, f = base(); snat(p, ["192.0.2.128/25"]); p["rules"][0]["source"]["cidrs"] = ["192.0.2.10/32"]; add("disjoint-allow-dormant-snat", p, f, "Allow outside SNAT selector remains untranslated; selector still retained and validated.")
    p, f = base(); snat(p); r = deepcopy(p["rules"][0]); r["id"] = "v6-independent"; r["family"] = "ipv6"; r["source"]["cidrs"] = ["2001:db8:1::10/128"]; r["destination"]["cidrs"] = ["2001:db8:3::10/128"]; p["rules"].append(r)
    add("independent-ipv6", p, f, "IPv6 explicit access remains untranslated and retains the ordinary paired-state policy.")
    p, f = base(); snat(p); add_dmz(p, f); p["services"].append({"id": "echo", "name": "Explicit internal ping", "protocol": "icmp", "ports": [], "icmp_types": [8]}); r = deepcopy(p["rules"][0]); r.update(id="local-echo", service_id="echo"); r["destination"] = {"zone_id": "dmz", "cidrs": ["198.18.0.10/32"]}; p["rules"].append(r)
    add("unrelated-interzone-icmp", p, f, "Same LAN sources but different egress zone are outside selected SNAT scope; explicit ICMP remains unchanged.")
    p, f = base(); add_dmz(p, f); snat(p); snat(p, ["198.18.0.0/24"], "dmz-out", source_zone="dmz"); r = deepcopy(p["rules"][0]); r["id"] = "dmz-web"; r["source"] = {"zone_id": "dmz", "cidrs": ["198.18.0.0/24"]}; p["rules"].append(r)
    add("two-internal-zones", p, f, "Two independent local source domains share one declared transit NAT address; no inter-zone permission inferred.")
    p, f = base(); snat(p, [f"192.0.2.{n}/32" for n in range(2, 130, 2)]); add("selector-cap-64", p, f, "Exactly64 disjoint raw source selectors in one translation.")
    p, f = base(); p["rules"] = []
    for i in range(128): snat(p, [f"192.0.2.{i + 2}/32"], f"n{i:03d}")
    add("translation-cap-128", p, f, "Exactly128 independent dormant selectors, full intent retained, no user pass.")
    p, f = native_boundary(); row = accepted("native-rule-cap-4096", p, f, "33fixed+1deny+2*(63*32+1*15)=4096 actual scalar rules; inline SNAT is part of authorized egress, not an extra rule."); assert row["expected"]["native_rule_count"] == 4096; yes.append(row)

    def reject(case, change, error, stage, note):
        p, f = base(); snat(p); change(p, f); no.append(refused(case, p, f, error, stage, note))
    reject("unknown-kind", lambda p, f: p["translations"][0].update(kind="other"), "ErrUnsupported", "parse", "Unsupported effect is never dropped.")
    reject("publication-kind", lambda p, f: p["translations"][0].update(kind="publish-ipv4"), "ErrUnsupported", "parse", "Publication requires separate reviewed source capability.")
    reject("mixed-unsupported", lambda p, f: p["translations"].append({"kind": "publish-ipv4"}), "ErrUnsupported", "parse", "No valid subset retained.")
    reject("empty-unsupported-object", lambda p, f: p.update(translations=[{}]), "ErrUnsupported", "parse", "Unknown kind retains existing unsupported convention.")
    reject("supported-missing-address", lambda p, f: p["translations"][0].pop("translated_address"), "ErrInput", "parse", "All six fields required.")
    reject("supported-extra-field", lambda p, f: p["translations"][0].update(static_port=True), "ErrInput", "parse", "Closed exact supported shape.")
    reject("wrong-source-cidr-type", lambda p, f: p["translations"][0].update(source_cidrs="192.0.2.0/24"), "ErrInput", "parse", "Array required.")
    reject("duplicate-translation-id", lambda p, f: p["translations"].append(deepcopy(p["translations"][0])), "ErrInput", "parse", "Repeated stable ID refuses even equal content.")
    reject("missing-source-zone", lambda p, f: p["translations"][0].update(source_zone_id="absent"), "ErrInput", "parse", "All references resolve.")
    reject("source-transit-role", lambda p, f: p["translations"][0].update(source_zone_id="wan", source_cidrs=["198.51.100.0/24"]), "ErrUnsupported", "parse", "Only local origin in this profile.")
    reject("egress-local-role", lambda p, f: p["translations"][0].update(egress_zone_id="lan"), "ErrUnsupported", "parse", "Only distinct sole transit egress.")
    reject("outside-source-zone", lambda p, f: p["translations"][0].update(source_cidrs=["198.51.100.0/24"]), "ErrInput", "parse", "Containment is intent validation.")
    reject("source-ipv6", lambda p, f: p["translations"][0].update(source_cidrs=["2001:db8:1::/64"]), "ErrInput", "parse", "No NAT66.")
    reject("source-host-bits", lambda p, f: p["translations"][0].update(source_cidrs=["192.0.2.1/24"]), "ErrInput", "parse", "Canonical masked prefix required.")
    reject("within-duplicate", lambda p, f: p["translations"][0].update(source_cidrs=["192.0.2.0/25", "192.0.2.0/25"]), "ErrInput", "parse", "Duplicate selector refuses.")
    reject("within-containing-overlap", lambda p, f: p["translations"][0].update(source_cidrs=["192.0.2.0/24", "192.0.2.0/25"]), "ErrInput", "parse", "Containing selector refuses.")
    reject("between-selector-overlap", lambda p, f: snat(p, ["192.0.2.128/25"], "other"), "ErrInput", "parse", "Overlap across identities refuses even equal translated address.")
    p, f = base(); p["zones"][0]["networks"] += ["10.0.0.0/7", "100.0.0.0/8"]
    for name, cidr in [("parent", "10.0.0.0/7"), ("between", "100.0.0.0/8"), ("child", "11.0.0.0/8")]: snat(p, [cidr], name)
    no.append(refused("numeric-overlap-not-bytewise", p, f, "ErrInput", "parse", "Bytewise adjacent scan would miss parent/child with100/8 between10/7 and11/8; numeric grouping must reject."))
    for name, address in [("ipv6-address", "2001:db8::1"), ("unspecified-address", "0.0.0.0"), ("loopback-address", "127.0.0.1"), ("linklocal-address", "169.254.1.1"), ("multicast-address", "224.0.0.1"), ("reserved-address", "240.0.0.1"), ("limited-broadcast-address", "255.255.255.255")]:
        reject(name, lambda p, f, a=address: p["translations"][0].update(translated_address=a), "ErrInput", "parse", "Restricted ordinary routed-unicast IPv4 class.")
    reject("selector-cap-65", lambda p, f: p["translations"][0].update(source_cidrs=[f"192.0.2.{i}/32" for i in range(2, 132, 2)]), "ErrInput", "parse", "Parser structural cap64, not compiler budget.")
    p, f = base(); p["rules"] = []
    for i in range(129): snat(p, [f"192.0.2.{i+2}/32"], f"n{i:03d}")
    no.append(refused("translation-cap-129", p, f, "ErrInput", "parse", "Parser translation cap128; no retained subset."))
    reject("translated-address-not-declared", lambda p, f: p["translations"][0].update(translated_address="198.51.100.20"), "ErrUnsupported", "source_nat", "Unbound valid intent lacks declared egress address.")
    reject("translated-address-on-local", lambda p, f: p["translations"][0].update(translated_address="192.0.2.1"), "ErrUnsupported", "source_nat", "A gateway address on another interface is insufficient.")
    reject("translated-additional-address-only", lambda p, f: (p["translations"][0].update(translated_address="198.51.100.20"), f["additional_gateway_addresses"].append("198.51.100.20")), "ErrUnsupported", "source_nat", "Additional gateway list has no egress owner binding.")
    reject("network-address-not-owned", lambda p, f: p["translations"][0].update(translated_address="198.51.100.0"), "ErrUnsupported", "source_nat", "Ordinary intent class but not declared valid egress host.")
    reject("malformed-broadcast-facts", lambda p, f: f["interfaces"][1].update(addresses=["198.51.100.255/24", "2001:db8:2::1/64", "fe80::2/64"]), "ErrInput", "source_nat", "Inherited facts rejection of actual subnet broadcast interface host.")
    reject("effective-gateway-only", lambda p, f: p["translations"][0].update(source_cidrs=["192.0.2.1/32"]), "ErrUnsupported", "source_nat", "No source remains after gateway exclusions.")
    reject("effective-network-only", lambda p, f: p["translations"][0].update(source_cidrs=["192.0.2.0/32"]), "ErrUnsupported", "source_nat", "No source remains after actual network endpoint exclusion.")
    reject("dormant-wrong-return-route", lambda p, f: (p["rules"].clear(), p["translations"][0].update(source_cidrs=["192.0.2.128/25"]), f["routes"].append({"prefix": "192.0.2.128/25", "interface": "em0"})), "ErrRoute", "source_nat", "No access intersection cannot hide invalid source route; management path remains outside wrong more-specific route.")
    reject("selected-icmp-allow", lambda p, f: p["services"][0].update(protocol="icmp", ports=[], icmp_types=[8]), "ErrUnsupported", "source_nat", "Same source/egress selected IPv4 ICMP cannot leak untranslated.")
    p, f = native_boundary(True); no.append(refused("native-rule-cap-4097", p, f, "ErrBudget", "source_nat", "Exactly one additional scalar deny beyond independent4096case; no partial preview."))
    p, f = base(); snat(p); raw = input_json(p); raw += " " * (256 * 1024 + 1 - len(raw.encode()))
    no.append(refused("policy-byte-cap-plus-one", p, f, "ErrInput", "parse", "Otherwise valid input padded to exactly262145bytes.", raw))
    p, f = base(); snat(p); p["rules"][0]["destination"]["cidrs"] = ["198.51.100.1/32"]
    add("empty-destination-dormant-snat", p, f, "Surviving valid selector/source route cannot create permission when gateway-only destination excludes empty; no fragments or NAT labels.")
    p, f = base(); snat(p, ["192.0.2.128/25"]); p["rules"][0]["source"]["cidrs"] = ["192.0.2.10/32"]; p["services"][0].update(protocol="icmp", ports=[], icmp_types=[8])
    add("nonselected-icmp-source", p, f, "Same zones but ICMP source outside SNAT selector retains explicit ordinary echo policy.")
    p, f = base(); snat(p); v4_only(p, f); p["zones"][1]["networks"] = ["10.99.0.0/24"]; f["interfaces"][1]["addresses"] = ["10.99.0.1/24"]; p["translations"][0]["translated_address"] = "10.99.0.1"
    add("private-transit-address", p, f, "Declared private transit IPv4 address is ordinary routed unicast; no blanket RFC1918 WAN ban.")
    p, f = base(); snat(p); v4_only(p, f); p["zones"][1]["networks"] = ["198.51.100.0/31"]; f["interfaces"][1]["addresses"] = ["198.51.100.0/31"]; p["translations"][0]["translated_address"] = "198.51.100.0"
    add("egress-31-host-zero", p, f, "Both /31 endpoints are hosts; no inferred network/broadcast exclusion.")
    p, f = base(); snat(p); v4_only(p, f); f["interfaces"][1]["addresses"] = ["198.51.100.0/32"]; p["translations"][0]["translated_address"] = "198.51.100.0"
    add("egress-32-host-zero", p, f, "Declared /32 host has no inferred subnet broadcast endpoint.")
    p, f = base(); snat(p, ["192.0.2.0/25", "192.0.2.128/25"])
    add("adjacent-same-identity", p, f, "Distinct adjacent raw selectors may normalize within one identity; full effective set matches one /24 without changing retained intent.")
    assert yes[-1]["expected"]["pf_utf8"] == yes[1]["expected"]["pf_utf8"]
    expected = deepcopy(yes[-1]["expected"]); p["translations"][0]["source_cidrs"].reverse()
    add("selector-set-permutation", p, f, "Bytewise canonical source-list serialization yields same identity/PF/review despite input permutation.")
    assert yes[-1]["expected"] == expected
    exact = deepcopy(yes[1]); exact["id"] = "candidate-exact-byte-cap"; exact["policy_json"] += " " * (262144 - len(exact["policy_json"].encode())); exact["notes"] = "Exactly262144 raw input bytes, same admitted canonical policy/PF/review."
    assert len(exact["policy_json"].encode()) == 262144; yes.append(exact)
    exact = deepcopy(yes[1]); exact["id"] = "facts-exact-byte-cap"; exact["facts_json"] += " " * (65536 - len(exact["facts_json"].encode())); exact["notes"] = "Exactly65536 raw declared-facts bytes, same normalized facts and output."
    assert len(exact["facts_json"].encode()) == 65536; yes.append(exact)
    reject("selected-icmp-empty-destination", lambda p, f: (p["services"][0].update(protocol="icmp", ports=[], icmp_types=[8]), p["rules"][0]["destination"].update(cidrs=["198.51.100.1/32"])), "ErrUnsupported", "source_nat", "Selected source+zonepair ICMP refuses before empty-destination emission shortcut.")
    reject("empty-selector-list", lambda p, f: p["translations"][0].update(source_cidrs=[]), "ErrInput", "parse", "At least one raw source selector required.")
    p, f = base(); snat(p); row = refused("facts-byte-cap-plus-one", p, f, "ErrInput", "source_nat", "Otherwise same valid facts padded to exactly65537bytes."); row["facts_json"] += " " * (65537 - len(row["facts_json"].encode())); no.append(row)
    proofs = [permission_proof(row) for row in yes]
    tuples = [
        {"id": "original-ingress", "input_tuple": ["192.0.2.10", "40000", "203.0.113.10", "443"], "expected": "Explicit original rule SYN admitted on local interface; stateA and original rule tag; no translation yet."},
        {"id": "original-egress", "input_tuple": ["192.0.2.10", "40000", "203.0.113.10", "443"], "expected": "Exact original-source fragment/tag/received-on matches final egress pass before nat-to; stateB stores original and translated keys; wire source198.51.100.1 with stock allocated port, not promised40000."},
        {"id": "reverse-ingress", "wire_tuple": ["203.0.113.10", "443", "198.51.100.1", "allocated-port"], "expected": "Stock stateB reverse association restores destination192.0.2.10:40000 before return egress; no new public listener."},
        {"id": "reverse-egress", "restored_tuple": ["203.0.113.10", "443", "192.0.2.10", "40000"], "expected": "Original stateA accepts corresponding reply on local interface; no fresh reverse initiation grant."},
        {"id": "uninitiated-reverse", "expected": "Without applicable states or independent reverse access, gateway/default rules deny; source translation alone creates no inbound permission."},
        {"id": "missing-paired-state", "expected": "Missing required state leg falls to ordinary rules; no implicit sloppy/midstream/extra pass repair. Actual expiry/collision/port allocation outcomes remain native-unrun."},
        {"id": "no-match-phase", "expected": "No preceding match nat-to changes later selector view. Inline final-pass translation happens after its original tuple selection, per retained7.9 source."},
    ]
    assert len({r["id"] for r in yes + no}) == len(yes) + len(no)
    return {"schema": "arxwall-source-nat-independent-v1", "compiler_profile": PROFILE,
            "provenance": {"author": "independent reviewer", "design_sha256": "99d203289bec4b74ea10c206a4fead0f3976e8f0a3f2fa17270b40bf35a3b8ef", "baseline_independent_oracle_sha256": "ab16801408e1722bcdf5af247b10aeff51c3a618c829a0633e12882f395872a1", "generation": "Pythonstdlib only; no Go/native/network/import of product or other expected generator; common F-L01 formulas retained with attribution.", "chronology": "Authored after scoped design CLEAR and before new Go implementation.", "scope": "Inert declared data and source reasoning; no native PF/traffic/security/resource/activation proof."},
            "accepted": yes, "refused": no, "permission_oracles": proofs,
            "tuple_reasoning": [{**t, "source_reasoning_only": True} for t in tuples]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="create new literal JSON exclusively")
    parser.add_argument("--check", action="store_true", help="check retained reproducibility")
    args = parser.parse_args()
    if args.write == args.check:
        parser.error("choose --write or --check")
    obj = fixtures()
    raw = (json.dumps(obj, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode()
    if args.write:
        with OUT.open("xb") as f: f.write(raw)
    else:
        assert OUT.read_bytes() == raw, "retained literal differs from independent oracle"
    print(json.dumps({"accepted": len(obj["accepted"]), "refused": len(obj["refused"]),
                      "permission_oracles": len(obj["permission_oracles"]),
                      "tuple_reasoning": len(obj["tuple_reasoning"]), "bytes": len(raw),
                      "sha256": sha256(raw).hexdigest()}))


if __name__ == "__main__":
    main()
