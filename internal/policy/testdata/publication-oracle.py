#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent F-P01/1 inert-data oracle and literal fixture author.

Common F-L01/F-S01 formulas are carried forward from the reviewer-authored
standalone source-nat-oracle.py SHA256 c9ffd8bb036ac5121906b7c352577f4a082f31b7e475d0f79464a43157327418.
The publication formula is independently authored from the frozen F-P01 contract.
This new file is self-contained and never imports/invokes an earlier oracle or
expected JSON, or Go implementation. Product code did not yet exist at authoring.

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


PROFILE = "openbsd-7.9-routed-static-publish-v1"
FILTER_PROFILE = "openbsd-7.9-routed-static-filter-v1"
OUT = Path(__file__).with_name("publication-independent.json")
GAPS = [
    "Topology facts are declared, not native observations.",
    "Native syntax, flow, state and resource qualification is unrun.",
    "Stock PF related-state/ND/MLD semantics; stronger controls are deferred in Core #97.",
    "Static IPv4 TCP/UDP source NAT and publication are supported; bounded logging is unsupported.",
    "Plan, verifier, activation and recovery authority are unavailable.",
    "PF text alone does not establish effective traffic or exposure.",
    "Publication-linked allows also govern directly routed target traffic; listener absence is declared, not observed.",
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
        if t["kind"] == "source-nat-ipv4":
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
    f["listeners"].sort(key=lambda x: (x["address"], x["protocol"], x["port"]))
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
                          "additional_gateway_addresses", "listeners"}
    assert facts["version"] == 1 and facts["profile"] == "declared-static-publication-v1"
    assert facts["routing_domain"] == 0
    assert len(canonical(facts)) <= 65536
    assert len(facts["listeners"]) <= 128
    seen_listeners = set()
    for listener in facts["listeners"]:
        assert set(listener) == {"address", "protocol", "port"}
        a = ip.ip_address(listener["address"])
        assert str(a) == listener["address"] and not getattr(a, "ipv4_mapped", None)
        assert listener["protocol"] in ("tcp", "udp")
        assert type(listener["port"]) is int and 1 <= listener["port"] <= 65535
        key = (str(a), listener["protocol"], listener["port"])
        assert key not in seen_listeners
        seen_listeners.add(key)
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


def bind_publications(p, f, zones, services, interfaces, routes, excluded, transit):
    rows = []
    ids, public_keys = set(), set()
    rule_ids = {r["id"]: (i, r) for i, r in enumerate(p["rules"])}
    for t in p["translations"]:
        assert t["id"] not in ids
        ids.add(t["id"])
        if t["kind"] != "publish-ipv4":
            continue
        assert set(t) == {"id", "kind", "ingress_zone_id", "external_address", "external_port", "protocol", "target_zone_id", "target_address", "target_port", "access_rule_id"}
        sz, dz = zones[t["ingress_zone_id"]], zones[t["target_zone_id"]]
        assert sz["scope"] == "transit" and dz["scope"] == "local"
        assert t["protocol"] in ("tcp", "udp")
        assert all(type(t[k]) is int and 1 <= t[k] <= 65535 for k in ("external_port", "target_port"))
        external, target = ip.ip_address(t["external_address"]), ip.ip_address(t["target_address"])
        assert all(a.version == 4 and not restricted(a) for a in (external, target))
        assert target in set(ip.ip_interface(a).ip for a in interfaces[dz["interfaces"][0]]["addresses"]) or any(target in n for n in networks(dz["networks"]) if n.version == 4)
        assert external in {ip.ip_interface(a).ip for a in interfaces[sz["interfaces"][0]]["addresses"]}
        assert not any(target.version == n.version and target in n for n in excluded + networks(f["protected_prefixes"]))
        key = (sz["id"], str(external), t["protocol"], t["external_port"])
        assert key not in public_keys
        public_keys.add(key)
        index, rule = rule_ids[t["access_rule_id"]]
        service = services[rule["service_id"]]
        assert rule["enabled"] and rule["action"] == "allow" and rule["family"] == "ipv4"
        assert rule["source"]["zone_id"] == sz["id"] and rule["destination"]["zone_id"] == dz["id"]
        assert rule["destination"]["cidrs"] == [str(host(target))]
        assert service["protocol"] == t["protocol"] and service["ports"] == [{"first": t["target_port"], "last": t["target_port"]}]
        source = exclude(networks(rule["source"]["cidrs"]), excluded + transit)
        assert source
        route_check(source, sz["interfaces"][0], routes)
        route_check([host(target)], dz["interfaces"][0], routes)
        for listener in f["listeners"]:
            if listener["protocol"] != t["protocol"] or listener["port"] != t["external_port"]:
                continue
            a = ip.ip_address(listener["address"])
            assert str(a) not in ("0.0.0.0", "::", str(external)), "declared listener conflict"
        mg = p["management_path"]
        assert not (t["protocol"] == "tcp" and str(external) == mg["destination_address"] and t["external_port"] == mg["destination_port"])
        for earlier in p["rules"][:index]:
            if not earlier["enabled"] or earlier["family"] != "ipv4" or earlier["source"]["zone_id"] != sz["id"] or earlier["destination"]["zone_id"] != dz["id"]:
                continue
            svc = services[earlier["service_id"]]
            if svc["protocol"] != t["protocol"] or not any(q["first"] <= t["target_port"] <= q["last"] for q in svc["ports"]):
                continue
            if not any(target in n for n in networks(earlier["destination"]["cidrs"])):
                continue
            other = exclude(networks(earlier["source"]["cidrs"]), excluded + transit)
            assert not any(a.overlaps(b) for a in source for b in other if a.version == b.version), "earlier matching source overlap"
        rows.append({"intent": deepcopy(t), "source_cidrs": strings(source), "disposition": "emitted",
                     "original_tuple": {"zone_id": sz["id"], "address": str(external), "port": t["external_port"], "protocol": t["protocol"]},
                     "translated_tuple": {"zone_id": dz["id"], "address": str(target), "port": t["target_port"], "protocol": t["protocol"]},
                     "access_rule_id": rule["id"], "labels": [], "native_rule_count": 0, "access_labels": []})
    return rows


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
        if t["kind"] == "publish-ipv4":
            continue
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
    publications = bind_publications(p, f, zones, services, interfaces, routes, routed_exclusions, transit_source)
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
    header = "# Arxwall F-P01/1 declared-static publication preview"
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
    for pub in publications:
        t = pub["intent"]
        iface = zones[t["ingress_zone_id"]]["interfaces"][0]
        for ordinal, source in enumerate(pub["source_cidrs"]):
            label = f'arx_p_{t["id"].replace("-", "_")}_r_{ordinal}'
            emit(f'match in on "{iface}" inet proto {t["protocol"]} from {source} '
                 f'to {t["external_address"]} port {t["external_port"]} '
                 f'rdr-to {t["target_address"]} port {t["target_port"]} label "{label}"')
            pub["labels"].append(label)
        pub["native_rule_count"] = len(pub["labels"])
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
    by_rule = {x["intent"]["id"]: x for x in reviews}
    for pub in publications:
        linked = by_rule[pub["access_rule_id"]]
        assert linked["disposition"] == "emitted"
        assert linked["source_cidrs"] == pub["source_cidrs"]
        pub["access_labels"] = linked["labels"][:]
    translations.extend(publications)
    translations.sort(key=lambda x: x["intent"]["id"])
    emit('block quick all label "arx_default"')
    assert len(rules) <= 4096, "accepted fixture native-rule bound"
    pf = ("\n".join(lines + rules) + "\n").encode("utf-8")
    assert len(pf) <= 1024 * 1024
    gaps = GAPS[:]
    if not source_nat:
        gaps[3] = "NAT/publication and bounded logging are unsupported."
    meta = {"version": 1, "compiler_profile": PROFILE if source_nat else FILTER_PROFILE,
            "policy_revision": identity(canonical(p), b"arxwall-policy-v1\n"),
            "facts_revision": identity(canonical(f), b"arxwall-publication-facts-v1\n"),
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


def add_dmz(p, f):
    p["zones"].append({"id":"dmz","name":"Internal DMZ","scope":"local","interfaces":["em2"],"networks":["198.18.0.0/24"]})
    f["interfaces"].append({"name":"em2","index":3,"addresses":["198.18.0.1/24"]})
    f["routes"].append({"prefix":"198.18.0.0/24","interface":"em2"})


def publication_base(proto="tcp", external_port=8443, target_port=443):
    p, f = base()
    f.update(profile="declared-static-publication-v1", listeners=[])
    p["services"][0].update(protocol=proto, ports=[{"first": target_port, "last": target_port}])
    p["rules"][0].update(id="published-web", name="Explicit backend access")
    source_rule(p, "wan", ["203.0.113.0/25"], "lan", ["192.0.2.20/32"])
    p["translations"] = [{"id": "public-web", "kind": "publish-ipv4", "ingress_zone_id": "wan",
        "external_address": "198.51.100.1", "external_port": external_port, "protocol": proto,
        "target_zone_id": "lan", "target_address": "192.0.2.20", "target_port": target_port,
        "access_rule_id": "published-web"}]
    return p, f


def target(p, address):
    p["translations"][0]["target_address"] = address
    p["rules"][0]["destination"]["cidrs"] = [address + "/32"]


def accepted(case_id, p, f, note):
    expected = compile_expected(p, f)
    row = {"id": case_id, "policy_json": input_json(p), "facts_json": input_json(f),
           "notes": note, "expected": expected}
    if any(t["kind"] == "publish-ipv4" for t in p["translations"]):
        row.update(filter_expected_error="ErrUnsupported", source_nat_expected_error="ErrUnsupported",
                   legacy_refusal_facts_json="null", legacy_refusal_before_facts=True)
    return row


def refused(case_id, p, f, error, stage, note):
    return {"id": case_id, "policy_json": input_json(p), "facts_json": input_json(f),
            "expected_error": error, "expected_stage": stage, "expected_output": None, "notes": note}


def predecessor(p, action="deny", cidrs=None):
    r = deepcopy(p["rules"][0]);r.update(id="earlier", action=action)
    if cidrs is not None:r["source"]["cidrs"] = cidrs
    p["rules"].insert(0, r)
    return r


def native_boundary(extra=False):
    p, f = publication_base();v4_only(p, f)
    p["management_path"]["source_cidrs"] = ["192.0.2.10/32"]
    template = deepcopy(p["rules"][0])
    p["services"].extend([
        {"id":"many", "name":"32 scalar ports", "protocol":"tcp", "ports":[{"first":1000 + i*2,"last":1000+i*2} for i in range(32)], "icmp_types":[]},
        {"id":"one", "name":"one scalar", "protocol":"tcp", "ports":[{"first":7000,"last":7000}], "icmp_types":[]}])
    many=deepcopy(template);many.update(id="padding-many",service_id="many")
    many["source"]={"zone_id":"lan","cidrs":[f"192.0.2.{2+i*2}/32" for i in range(63)]}
    many["destination"]={"zone_id":"wan","cidrs":["203.0.113.20/32"]}
    few=deepcopy(many);few.update(id="padding-few",service_id="one")
    few["source"]["cidrs"]=[f"192.0.2.{130+i*2}/32" for i in range(25)]
    deny=deepcopy(few);deny.update(id="padding-deny",action="deny")
    deny["source"]["cidrs"]=["192.0.2.220/32"]
    p["rules"] += [many,few,deny]
    if extra:
        another=deepcopy(deny);another["id"]="padding-plus-one";p["rules"].append(another)
    # 10 fixed/default +1rdr+2linked +2*(63*32+25)+1deny =4096.
    return p,f


def permission_proof(row):
    p=json.loads(row["policy_json"]);f=json.loads(row["facts_json"])
    no_publication=deepcopy(p)
    no_publication["translations"]=[t for t in p["translations"] if t["kind"]!="publish-ipv4"]
    plain=compile_expected(no_publication,f)
    expected=row["expected"]
    without_rdr="\n".join(line for line in expected["pf_utf8"].splitlines() if not line.startswith("match in "))+"\n"
    assert without_rdr == plain["pf_utf8"], "publication added/removed an access permission"
    review=json.loads(expected["canonical_utf8"]);rules={x["intent"]["id"]:x for x in review["rules"]}
    pubs=[]
    for t in review["translations"]:
        if t["intent"]["kind"]!="publish-ipv4":continue
        linked=rules[t["access_rule_id"]]
        assert t["source_cidrs"]==linked["source_cidrs"]
        assert t["access_labels"]==linked["labels"]
        assert t["native_rule_count"]==len(t["source_cidrs"])==len(t["labels"])
        assert all(s.startswith("arx_p_"+t["intent"]["id"].replace("-","_")+"_r_") for s in t["labels"])
        pubs.append({"translation_id":t["intent"]["id"],"source_equals_linked_effective_source":True,
            "access_labels_equal_unchanged_linked_labels":True,"match_count":len(t["labels"]),
            "mapping_adds_no_pass":True})
    return {"case_id":row["id"],"ordinary_pf_exact_after_removing_rdr_matches":True,
            "publications":pubs,"scope":"inert source-contract equality; not native PF or effective exposure"}


def fresh_tuple(policy, source, address, port, protocol):
    # Explicit independent one-packet mathematics for the small fixture below.
    # No state machine, route/stack model or claim of execution is provided.
    p=normalized_policy(policy);original=address;original_port=port;mapping=None
    for t in p["translations"]:
        if t["kind"]!="publish-ipv4" or t["protocol"]!=protocol or t["external_address"]!=address or t["external_port"]!=port:continue
        rule=next(r for r in p["rules"] if r["id"]==t["access_rule_id"])
        if any(ip.ip_address(source) in n for n in networks(rule["source"]["cidrs"])):
            address,port,mapping=t["target_address"],t["target_port"],t["id"]
    if address=="198.51.100.1":
        action,rule_id="deny_gateway",None
    else:
        action,rule_id="deny_default",None
        services={s["id"]:s for s in p["services"]}
        for rule in p["rules"]:
            if not rule["enabled"] or rule["family"]!="ipv4" or rule["source"]["zone_id"]!="wan" or rule["destination"]["zone_id"]!="lan":continue
            svc=services[rule["service_id"]]
            if svc["protocol"]!=protocol or not any(q["first"]<=port<=q["last"] for q in svc["ports"]):continue
            if not any(ip.ip_address(source) in n for n in networks(rule["source"]["cidrs"])) or not any(ip.ip_address(address) in n for n in networks(rule["destination"]["cidrs"])):continue
            action,rule_id=rule["action"],rule["id"];break
    return {"input":{"source":source,"destination":original,"port":original_port,"protocol":protocol},
            "post_translation":{"destination":address,"port":port},"translation_id":mapping,
            "fresh_action":action,"access_rule_id":rule_id,"source_reasoning_only":True}


def fixtures():
    yes,no=[],[]
    def add(name,p,f,note):
        row=accepted(name,p,f,note);yes.append(row);return row
    p,f=publication_base();baseline=add("tcp-port-remap",p,f,"Explicit8443→443; ordinary linked ACL retains direct-target443 permission.")
    p,f=publication_base("udp",53,53);add("udp-identity-port",p,f,"UDP address mapping with unchanged port and ordinary UDP paired states.")
    p,f=publication_base("udp",5353,53);add("udp-port-remap",p,f,"UDP5353→53 changes both selectors before ordinary ACL selection.")
    p,f=publication_base();other=deepcopy(p["translations"][0]);other.update(id="another-public",external_port=9443);p["translations"].append(other)
    multiple=add("two-public-tuples-one-allow",p,f,"Two mappings share the exact same ordinary ingress/egress labels; no duplicate access passes.")
    p["translations"].reverse();p["zones"].reverse();f["interfaces"].reverse();f["routes"].reverse();f["protected_prefixes"].reverse()
    row=add("set-permutation",p,f,"Independent set canonicalization leaves all expected outputs equal.");assert row["expected"]==multiple["expected"]
    p,f=publication_base();p["zones"][0]["name"]="Caf\u00e9 <>& \u2028\u2029 \U0001f642";p["rules"][0]["name"]='Display "only" \\ retained'
    row=add("unicode-intent-fidelity",p,f,"Unchanged Unicode retained in canonical policy/review, never PF syntax.");assert row["expected"]["pf_utf8"]==baseline["expected"]["pf_utf8"]
    p,f=publication_base();p["rules"][0]["source"]["cidrs"]=["203.0.113.128/25","203.0.113.0/25"]
    add("source-protection-exclusion",p,f,"Upper source half is explicitly protected and absent from BOTH linked ACL and publication matches; full declared intent remains.")
    p,f=publication_base();p["rules"][0]["source"]["cidrs"]=["192.0.2.10/32","203.0.113.10/32","198.51.100.1/32"]
    add("local-and-gateway-source-exclusion",p,f,"Local/gateway WAN-spoof origins cannot acquire mapping; remote source remains.")
    for case,change in [
        ("earlier-disabled-overlap",lambda p,r:r.update(enabled=False)),
        ("earlier-source-disjoint",lambda p,r:r["source"].update(cidrs=["198.18.10.0/24"])),
        ("earlier-target-disjoint",lambda p,r:r["destination"].update(cidrs=["192.0.2.30/32"])),
        ("earlier-port-disjoint",lambda p,r:(p["services"].append({"id":"other","name":"Other","protocol":"tcp","ports":[{"first":444,"last":444}],"icmp_types":[]}),r.update(service_id="other"))),
        ("earlier-protocol-disjoint",lambda p,r:(p["services"].append({"id":"other","name":"Other","protocol":"udp","ports":[{"first":443,"last":443}],"icmp_types":[]}),r.update(service_id="other")))] :
        p,f=publication_base();r=predecessor(p);change(p,r);add(case,p,f,"Earlier rule provably cannot match this publication's translated tuple/sources; preserves rule order.")
    p,f=publication_base();later=deepcopy(p["rules"][0]);later.update(id="later-deny",action="deny");p["rules"].append(later)
    add("later-deny-stays-later",p,f,"Ordinary earlier linked quick allow remains first; publication does not reorder a later deny.")
    p,f=publication_base();out=deepcopy(p["rules"][0]);out.update(id="outbound",name="Separate authorized outbound")
    out["source"]={"zone_id":"lan","cidrs":["192.0.2.128/25"]};out["destination"]={"zone_id":"wan","cidrs":["198.18.10.10/32"]};p["rules"].append(out);snat(p,["192.0.2.128/25"])
    add("mixed-publication-and-snat",p,f,"RDR matches only inbound mapping; separate SNAT stays inline on its own authorized egress; no inbound source rewrite.")
    p,f=publication_base();r=deepcopy(p["rules"][0]);r.update(id="independent-v6",family="ipv6")
    r["source"]["cidrs"]=["2001:db8:3::10/128"];r["destination"]["cidrs"]=["2001:db8:1::20/128"];p["rules"].append(r)
    add("independent-ipv6",p,f,"IPv6 access has no translation, retains ordinary explicit permission and stock controls.")
    p,f=publication_base();p["translations"]=[];add("empty-new-profile",p,f,"Empty translations still require new facts and return distinct F-P01 identity/header.")
    p,f=base();f.update(profile="declared-static-publication-v1",listeners=[]);snat(p)
    add("snat-only-new-profile",p,f,"New compiler accepts source-only intent without fallback; keeps new report/header/domain.")
    p,f=publication_base();f["listeners"]=[{"address":"2001:db8::10","protocol":"tcp","port":8443},{"address":"0.0.0.0","protocol":"udp","port":8443},{"address":"198.51.100.2","protocol":"tcp","port":8443},{"address":"::","protocol":"tcp","port":8444}]
    a=add("nonconflicting-declared-listeners",p,f,"Exact other address/protocol/port and nonwildcardIPv6 do not conflict.")
    f["listeners"].reverse();row=add("listener-set-permutation",p,f,"Address/protocol bytewise then NUMERIC port sorting is canonical.");assert a["expected"]==row["expected"]
    p,f=publication_base();f["listeners"]=[{"address":"0.0.0.0","protocol":"tcp","port":n} for n in (10,2,100)]
    add("listener-numeric-port-order",p,f,"Ports canonicalize2,10,100 rather than lexical10,100,2.")
    p,f=publication_base();f["listeners"]=[{"address":"::","protocol":"udp","port":i+1} for i in range(128)]
    add("listener-cap-128",p,f,"Exactly128 complete unique declared entries; absence still unobserved.")
    p,f=publication_base();template=p["translations"][0];p["translations"]=[dict(template,id=f"p{i:03d}",external_port=10000+i) for i in range(128)]
    add("translation-cap-128",p,f,"128 distinct public ports share one exact authorization;128RDR matches, one unchanged ACL pair.")
    p,f=publication_base();p["rules"][0]["source"]["cidrs"]=[f"198.18.10.{2*i}/32" for i in range(64)]
    add("source-selector-cap-64",p,f,"64 nonadjacent canonical sources generate64 zero-based match labels and unchanged exact access-label references.")
    p,f=publication_base();v4_only(p,f);p["zones"][1]["networks"]=["198.51.100.0/31"];f["interfaces"][1]["addresses"]=["198.51.100.0/31"];p["translations"][0]["external_address"]="198.51.100.0"
    add("external-31-host-zero",p,f,"No broadcast/network inference for /31 declared host zero.")
    p,f=publication_base();v4_only(p,f);f["interfaces"][1]["addresses"]=["198.51.100.0/32"];p["translations"][0]["external_address"]="198.51.100.0"
    add("external-32-host-zero",p,f,"Declared /32 host zero is not a subnet broadcast.")
    p,f=publication_base();v4_only(p,f);p["zones"][0]["networks"]=["192.0.2.0/31"];f["interfaces"][0]["addresses"]=["192.0.2.1/31"];f["routes"]=[{"prefix":"0.0.0.0/0","interface":"em0"},{"prefix":"192.0.2.0/31","interface":"em1"}];p["management_path"]["source_cidrs"]=["192.0.2.0/32"];target(p,"192.0.2.0")
    add("target-31-host-zero",p,f,"Peer /31 zero endpoint is usable; actual gateway1 remains excluded.")
    p,f=publication_base();v4_only(p,f);f["interfaces"][0]["addresses"]=["192.0.2.1/32"];target(p,"192.0.2.0")
    add("target-32-interface-no-broadcast",p,f,"No subnetedge inferred from /32 gateway, while backend belongs to declared local /24.")
    p,f=native_boundary();row=add("native-rule-cap-4096",p,f,"10fixed/default+1match+2linked+2*(63*32+25)+1deny=4096 scalar native rules.");assert row["expected"]["native_rule_count"]==4096
    p,f=publication_base(external_port=1,target_port=65535);p["translations"][0]["id"]="p"*32
    add("port-and-id-boundaries",p,f,"External port1, target65535, translation ID32bytes and bounded zero-based labels.")
    p,f=publication_base();p["rules"][0]["source"]["cidrs"]=["203.0.113.0/24"];predecessor(p,"deny",["203.0.113.128/25"])
    add("earlier-only-excluded-source",p,f,"Earlier raw overlap lies wholly in protected sources; both effective sets exclude it, so no surviving-source overlap exists.")
    for case,field,limit in [("policy-byte-exact","policy_json",262144),("facts-byte-exact","facts_json",65536)]:
        row=deepcopy(baseline);row["id"]=case;row[field]+=" "*(limit-len(row[field].encode()));row["notes"]="Exact raw input cap with unchanged canonical identity/output.";assert len(row[field].encode())==limit;yes.append(row)

    def reject(name,change,error="ErrInput",stage="parse",note="Closed supported shape/refusal; never partial output."):
        p,f=publication_base();change(p,f);no.append(refused(name,p,f,error,stage,note))
    reject("unknown-kind",lambda p,f:p["translations"][0].update(kind="arbitrary"),"ErrUnsupported")
    reject("mixed-unknown-kind",lambda p,f:p["translations"].append({"kind":"other"}),"ErrUnsupported")
    reject("missing-field",lambda p,f:p["translations"][0].pop("target_port"))
    reject("unknown-field",lambda p,f:p["translations"][0].update(rewrite_source=True))
    reject("external-port-zero",lambda p,f:p["translations"][0].update(external_port=0))
    reject("target-port-65536",lambda p,f:p["translations"][0].update(target_port=65536))
    reject("float-port",lambda p,f:p["translations"][0].update(external_port=8443.0))
    reject("upper-protocol",lambda p,f:p["translations"][0].update(protocol="TCP"))
    reject("missing-access-reference",lambda p,f:p["translations"][0].update(access_rule_id="absent"))
    reject("missing-zone-reference",lambda p,f:p["translations"][0].update(target_zone_id="absent"))
    reject("disabled-link",lambda p,f:p["rules"][0].update(enabled=False))
    reject("deny-link",lambda p,f:p["rules"][0].update(action="deny"))
    reject("broad-destination-link",lambda p,f:p["rules"][0]["destination"].update(cidrs=["192.0.2.0/24"]))
    reject("wrong-target-link",lambda p,f:p["rules"][0]["destination"].update(cidrs=["192.0.2.21/32"]))
    reject("range-port-link",lambda p,f:p["services"][0].update(ports=[{"first":443,"last":444}]))
    reject("wrong-protocol-link",lambda p,f:p["services"][0].update(protocol="udp"))
    reject("wrong-zone-link",lambda p,f:p["rules"][0]["source"].update(zone_id="lan",cidrs=["192.0.2.10/32"]))
    reject("duplicate-translation-id",lambda p,f:p["translations"].append(dict(p["translations"][0],external_port=9443)))
    reject("duplicate-public-tuple",lambda p,f:p["translations"].append(dict(p["translations"][0],id="second")))
    reject("cross-kind-duplicate-id",lambda p,f:snat(p,identity_value="public-web"))
    p,f=publication_base();add_dmz(p,f)
    t=p["translations"][0];t.update(ingress_zone_id="lan",external_address="192.0.2.1",target_zone_id="dmz",target_address="198.18.0.20")
    p["rules"][0]["source"]={"zone_id":"lan","cidrs":["192.0.2.10/32"]}
    p["rules"][0]["destination"]={"zone_id":"dmz","cidrs":["198.18.0.20/32"]}
    no.append(refused("hairpin-local-ingress",p,f,"ErrUnsupported","parse","All numeric containment/linkage valid; local ingress role itself unsupported."))
    p,f=publication_base();p["translations"][0].update(target_zone_id="wan",target_address="198.51.100.20");p["rules"][0]["destination"]={"zone_id":"wan","cidrs":["198.51.100.20/32"]}
    no.append(refused("transit-target-role",p,f,"ErrUnsupported","parse","Consistent link/target containment, but target role is transit rather than local."))
    for case,addr in [("ipv6-external","2001:db8:2::1"),("mapped-external","::ffff:198.51.100.1"),("unspecified-external","0.0.0.0"),("multicast-external","224.0.0.1"),("reserved-external","240.0.0.1"),("limited-broadcast-external","255.255.255.255"),("external-outside-zone","198.18.10.1")]:
        reject(case,lambda p,f,a=addr:p["translations"][0].update(external_address=a))
    reject("external-not-owned",lambda p,f:p["translations"][0].update(external_address="198.51.100.2"),"ErrUnsupported","publication")
    reject("external-additional-only",lambda p,f:(p["translations"][0].update(external_address="198.51.100.2"),f["additional_gateway_addresses"].append("198.51.100.2")),"ErrUnsupported","publication")
    reject("target-gateway",lambda p,f:target(p,"192.0.2.1"),"ErrUnsupported","publication")
    reject("target-additional-gateway",lambda p,f:target(p,"192.0.2.254"),"ErrUnsupported","publication")
    reject("target-subnet-network",lambda p,f:target(p,"192.0.2.0"),"ErrUnsupported","publication")
    reject("target-subnet-broadcast",lambda p,f:target(p,"192.0.2.255"),"ErrUnsupported","publication")
    reject("target-explicit-protected",lambda p,f:f["protected_prefixes"].append("192.0.2.20/32"),"ErrUnsupported","publication")
    reject("empty-protected-source",lambda p,f:p["rules"][0]["source"].update(cidrs=["203.0.113.128/25"]),"ErrUnsupported","publication")
    reject("target-wrong-route",lambda p,f:f["routes"].append({"prefix":"192.0.2.20/32","interface":"em0"}),"ErrRoute","publication")
    reject("source-wrong-route",lambda p,f:f["routes"].append({"prefix":"203.0.113.0/25","interface":"em1"}),"ErrRoute","publication")
    reject("duplicate-route",lambda p,f:f["routes"].append(deepcopy(f["routes"][0])),"ErrRoute","publication")
    reject("bad-subnet-interface-facts",lambda p,f:f["interfaces"][1].update(addresses=["198.51.100.255/24","2001:db8:2::1/64","fe80::2/64"]),"ErrInput","publication")
    for action in ("allow","deny"):
        for overlap in ("full","partial"):
            reject("earlier-"+action+"-"+overlap,lambda p,f,a=action,o=overlap:predecessor(p,a,None if o=="full" else ["203.0.113.64/26"]),"ErrUnsupported","publication","Any earlier enabled overlap refuses the WHOLE mapping; never clip/reorder.")
    p,f=publication_base();r=predecessor(p,"allow",["203.0.113.64/26"]);r["destination"]["cidrs"]=["192.0.2.0/24"]
    p["services"].append({"id":"range","name":"Containing port range","protocol":"tcp","ports":[{"first":440,"last":450}],"icmp_types":[]});r["service_id"]="range"
    no.append(refused("earlier-broad-destination-port-range",p,f,"ErrUnsupported","publication","Earlier source overlap plus containing destination prefix/port range counts, even without an exact tuple-shaped rule."))
    for case,address in [("listener-exact","198.51.100.1"),("listener-v4-wildcard","0.0.0.0"),("listener-v6-wildcard","::")]:
        reject(case,lambda p,f,a=address:f["listeners"].append({"address":a,"protocol":"tcp","port":8443}),"ErrUnsupported","publication")
    reject("missing-listener-inventory",lambda p,f:f.pop("listeners"),"ErrInput","publication")
    reject("old-facts-profile",lambda p,f:f.update(profile="declared-static-v1"),"ErrInput","publication")
    reject("listener-scoped-ipv6",lambda p,f:f["listeners"].append({"address":"fe80::1%em0","protocol":"tcp","port":2}),"ErrInput","publication")
    reject("listener-port-zero",lambda p,f:f["listeners"].append({"address":"0.0.0.0","protocol":"tcp","port":0}),"ErrInput","publication")
    reject("listener-port-65536",lambda p,f:f["listeners"].append({"address":"::","protocol":"tcp","port":65536}),"ErrInput","publication")
    reject("listener-float-port",lambda p,f:f["listeners"].append({"address":"::","protocol":"tcp","port":1.0}),"ErrInput","publication")
    reject("listener-mapped-address",lambda p,f:f["listeners"].append({"address":"::ffff:198.51.100.1","protocol":"tcp","port":2}),"ErrInput","publication")
    reject("listener-extra-field",lambda p,f:f["listeners"].append({"address":"::","protocol":"tcp","port":2,"verified":True}),"ErrInput","publication")
    reject("listener-duplicate",lambda p,f:f.update(listeners=[{"address":"::","protocol":"udp","port":2}]*2),"ErrInput","publication")
    reject("listener-cap-129",lambda p,f:f.update(listeners=[{"address":"::","protocol":"udp","port":i+1} for i in range(129)]),"ErrInput","publication")
    p,f=publication_base();p["translations"]=[dict(p["translations"][0],id=f"p{i:03d}",external_port=10000+i) for i in range(129)];no.append(refused("translation-cap-129",p,f,"ErrInput","parse","Combined structural translation cap128; no truncation."))
    p,f=native_boundary(True);no.append(refused("native-rule-cap-4097",p,f,"ErrBudget","publication","One additional scalar deny exceeds4096; RDR rows count in total."))
    for case,field,limit in [("policy-byte-plus-one","policy_json",262145),("facts-byte-plus-one","facts_json",65537)]:
        p,f=publication_base();row=refused(case,p,f,"ErrInput","parse" if field=="policy_json" else "publication","One raw byte above fixed input cap.");row[field]+=" "*(limit-len(row[field].encode()));assert len(row[field].encode())==limit;no.append(row)
    # Independently derive a byte-heavy case from scalar literal line lengths;
    # no Go counter, encoder or native parser is consulted.
    p,f=publication_base()
    for z in p["zones"]:
        z["networks"]=[x.replace("2001:db8:1::","2001:db8:1111:1111::").replace("2001:db8:2::","2001:db8:2222:2222::") for x in z["networks"]]
    for i in f["interfaces"]:
        i["addresses"]=[x.replace("2001:db8:1::","2001:db8:1111:1111::").replace("2001:db8:2::","2001:db8:2222:2222::") for x in i["addresses"]]
    for r in f["routes"]:r["prefix"]=r["prefix"].replace("2001:db8:1::","2001:db8:1111:1111::")
    f["additional_gateway_addresses"]=[x.replace("2001:db8:1::","2001:db8:1111:1111::") for x in f["additional_gateway_addresses"]]
    svc={"id":"many","name":"32 scalar ports","protocol":"tcp","ports":[{"first":1000+2*i,"last":1000+2*i} for i in range(32)],"icmp_types":[]};p["services"].append(svc)
    rr=deepcopy(p["rules"][0]);rr.update(id="a"*32,family="ipv6",service_id="many")
    rr["source"]["cidrs"]=[str(ip.ip_network((int(ip.ip_address("2001:db8:2222:2222:eeee:eeee:eeee:eeee"))+2*i,128))) for i in range(63)]
    rr["destination"]["cidrs"]=["2001:db8:1111:1111:aaaa:aaaa:aaaa:aaaa/128"];p["rules"].append(rr)
    floor=0;ordinal=0;tag="arx_r_"+rr["id"]
    for src in sorted(rr["source"]["cidrs"]):
        for port in svc["ports"]:
            selector=f'inet6 proto tcp from {src} to {rr["destination"]["cidrs"][0]} port {port["first"]} flags S/SA keep state (if-bound)'
            floor+=len(f'pass in quick on "em0" {selector} tag "{tag}" label "{tag}_i_{ordinal}"\n'.encode())
            floor+=len(f'pass out quick on "em1" {selector} tagged "{tag}" received-on "em0" label "{tag}_o_{ordinal}"\n'.encode())
            ordinal+=1
    assert floor>1048576 and baseline["expected"]["native_rule_count"]+2*ordinal<4096
    row=refused("pf-byte-cap-below-native-cap",p,f,"ErrBudget","publication","Independent scalar access-line length floor exceeds1MiB while total4067native rules stays below4096.")
    row["independent_size_bound"]={"ordinary_v6_lines":2*ordinal,"ordinary_v6_bytes_floor":floor,"native_rule_count":baseline["expected"]["native_rule_count"]+2*ordinal,"pf_limit":1048576};no.append(row)
    # Helper microcases specify the public compiler's existing shared bounded
    # arithmetic, without pretending a Go-sort comparison schedule is an oracle.
    prefix_cases=[{"id":"prefix-cap-4096","prefixes":["10.0.0.0/8"]*4096,"expected_count":1,"expected_error":"","note":"Internal prefix-work raw-list cap; duplicate internal entries normalize to one well within work budget, not an accepted duplicate policy selector."},
                  {"id":"prefix-cap-4097","prefixes":["10.0.0.0/8"]*4097,"expected_count":0,"expected_error":"ErrBudget","note":"Intermediate raw-list length refuses BEFORE deduplication."}]
    assert len(minimal(networks(prefix_cases[0]["prefixes"])))==1
    work_cases=[{"id":"last-work-step","operations_before":1048575,"requested_steps":1,"successful_steps":1,"operations_after":1048576,"expected_error":""},
                {"id":"one-step-over","operations_before":1048575,"requested_steps":2,"successful_steps":1,"operations_after":1048576,"expected_error":"ErrBudget"}]
    tuple_policy,_=publication_base()
    tuples=[dict(id=name,**fresh_tuple(tuple_policy,*args)) for name,args in [
      ("original-public-remap",("203.0.113.10","198.51.100.1",8443,"tcp")),
      ("direct-target-explicit-allow",("203.0.113.10","192.0.2.20",443,"tcp")),
      ("direct-target-wrong-port",("203.0.113.10","192.0.2.20",8443,"tcp")),
      ("nonselected-source",("198.18.10.10","198.51.100.1",8443,"tcp")),
      ("nonselected-original-port",("203.0.113.10","198.51.100.1",443,"tcp")),
      ("nonselected-protocol",("203.0.113.10","198.51.100.1",8443,"udp")),
      ("nonselected-public-address",("203.0.113.10","198.51.100.2",8443,"tcp"))]]
    tuples += [{"id":"reverse-on-backend-leg","source_reasoning_only":True,"expected":"Corresponding backend reply consults paired egress state. No fresh reverse-initiation or automatic hairpin/source rewrite is added; native state behavior unrun."},
               {"id":"reverse-on-public-leg","source_reasoning_only":True,"expected":"Corresponding original-public ingress state retains original/translated keys for reverse address+port restoration. Four-leg native qualification remains unrun."},
               {"id":"missing-state-leg","source_reasoning_only":True,"expected":"No implicit midstream/sloppy/extra-pass repair; any independently applicable ordinary rule remains explicit. Native expiry/collision behavior unrun."}]
    assert len({r["id"] for r in yes+no})==len(yes)+len(no)
    proofs=[permission_proof(row) for row in yes]
    return {"schema":"arxwall-publication-independent-v1","compiler_profile":PROFILE,
      "provenance":{"author":"independent reviewer","design_sha256":"bc27dc5d1baf180af50c592efc2c65e9ed1b06516056f5dd22fe41db7d578e95",
        "carried_forward_source_nat_oracle_sha256":"c9ffd8bb036ac5121906b7c352577f4a082f31b7e475d0f79464a43157327418",
        "generation":"Self-contained Pythonstdlib only; carried-forward independent F-L01/F-S01 formulas plus independently authored F-P01; no Go/product/native/network or other oracle imports/invocations.",
        "chronology":"Frozen before publication Go implementation; old fixtures/generators untouched.",
        "label_ordinals":"Zero-based within each publication canonical effective source list; ID hyphen→underscore.",
        "canonical":"UTF8 restricted JCS; outer JSON ensure_asciiTrue preserves every decoded expected value.",
        "scope":"Inert declared data and source-contract/tuple mathematics, not native PF/state/security/exposure/activation proof."},
      "accepted":yes,"refused":no,"permission_oracles":proofs,"tuple_reasoning":tuples,
      "prefix_boundaries":prefix_cases,"work_boundaries":work_cases,
      "additional_product_boundary_obligations":["Shared exact-work replay and one-short refusal through full compiler, deterministic for repeated input.","Byte-heavy PF output below4096native rules must fail nil ErrBudget above1MiB; actual canonical review byte size above2MiB must fail nil ErrBudget.","Test management collision guard even if current strict zone/binding facts make it unreachable independently of earlier structural checks.","Detached outputs, concurrent replay, duplicate JSON keys, invalid Unicode, input depth8/9 and existing parser bounds remain full product test obligations."]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if args.write==args.check:parser.error("choose --write or --check")
    obj=fixtures();raw=(json.dumps(obj,ensure_ascii=True,indent=2,allow_nan=False)+"\n").encode()
    if args.write:
        with OUT.open("xb") as f:f.write(raw)
    else:assert OUT.read_bytes()==raw,"retained literal differs from independent oracle"
    print(json.dumps({"accepted":len(obj["accepted"]),"refused":len(obj["refused"]),"permission_oracles":len(obj["permission_oracles"]),"tuple_reasoning":len(obj["tuple_reasoning"]),"prefix_boundaries":len(obj["prefix_boundaries"]),"work_boundaries":len(obj["work_boundaries"]),"bytes":len(raw),"sha256":sha256(raw).hexdigest()}))


if __name__=="__main__":main()
