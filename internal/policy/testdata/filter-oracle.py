#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent F-L01/1 inert-data oracle and literal fixture author.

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


PROFILE = "openbsd-7.9-routed-static-filter-v1"
OUT = Path(__file__).with_name("filter-independent.json")
GAPS = [
    "Topology facts are declared, not native observations.",
    "Native syntax, flow, state and resource qualification is unrun.",
    "Stock PF related-state/ND/MLD semantics; stronger controls are deferred in Core #97.",
    "NAT/publication and bounded logging are unsupported.",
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
    assert policy["translations"] == []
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


def compile_expected(policy, facts):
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
    lines = ["# Arxwall F-L01/1 declared-static filter preview"] + OPTIONS[:]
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
        ordinal = 0
        for src in lowered[0]:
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
                        emit(f'pass out quick on "{di}" {selectors}{state} tagged "{tag}" '
                             f'received-on "{si}" label "{lo}"')
                        row["labels"].extend([li, lo])
                    ordinal += 1
        row["native_rule_count"] = len(row["labels"])
        assert all(len(s.encode("ascii")) < 64 for s in row["labels"])
        reviews.append(row)
    emit('block quick all label "arx_default"')
    assert len(rules) <= 4096, "accepted fixture native-rule bound"
    pf = ("\n".join(lines + rules) + "\n").encode("utf-8")
    assert len(pf) <= 1024 * 1024
    meta = {"version": 1, "compiler_profile": PROFILE,
            "policy_revision": identity(canonical(p), b"arxwall-policy-v1\n"),
            "facts_revision": identity(canonical(f), b"arxwall-filter-facts-v1\n"),
            "pf_sha256": identity(pf), "native_rule_count": len(rules),
            "zone_bindings": bindings,
            "management": {"intent": deepcopy(mg), "source_cidrs": strings(mg_sources)},
            "rules": reviews, "coverage_gaps": GAPS[:]}
    raw = canonical(meta)
    assert len(raw) <= 2 * 1024 * 1024
    return {"policy_revision": meta["policy_revision"], "facts_revision": meta["facts_revision"],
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


def accepted(case_id, p, f, note, raw_facts=None):
    raw_p, raw_f = input_json(p), input_json(f) if raw_facts is None else raw_facts
    assert len(raw_f.encode("utf-8")) <= 65536
    return {"id": case_id, "policy_json": raw_p, "facts_json": raw_f,
            "notes": note, "expected": compile_expected(p, f)}


def refused(case_id, p, f, error, note, raw_facts=None):
    return {"id": case_id, "policy_json": input_json(p),
            "facts_json": input_json(f) if raw_facts is None else raw_facts,
            "expected_error": error, "expected_output": None, "notes": note}


def fixtures():
    yes, no = [], []
    p, f = base()
    yes.append(accepted("dual-stack-v4-flow", p, f, "Own gateway and actual subnet edges excluded; protected transit half removed; paired TCP states."))
    p, f = base()
    p["zones"].reverse(); f["interfaces"].reverse(); f["routes"].reverse()
    for i in f["interfaces"]: i["addresses"].reverse()
    f["protected_prefixes"].reverse(); f["additional_gateway_addresses"].reverse()
    p["management_path"]["source_cidrs"].reverse()
    yes.append(accepted("set-permutations", p, f, "Literal PF/canonical/revisions equal dual-stack-v4-flow."))
    p, f = base(); v4_only(p, f)
    yes.append(accepted("v4-only", p, f, "No ND/MLD rules; both-family gateway and anti-spoof lines still emitted."))
    p, f = base()
    for z in p["zones"]: z["networks"] = [s for s in z["networks"] if ":" in s]
    for i in f["interfaces"]: i["addresses"] = [s for s in i["addresses"] if ":" in s]
    f["routes"] = [r for r in f["routes"] if ":" in r["prefix"]]
    f["protected_prefixes"] = [s for s in f["protected_prefixes"] if ":" in s]
    f["additional_gateway_addresses"] = [s for s in f["additional_gateway_addresses"] if ":" in s]
    source_rule(p, "lan", ["2001:db8:1::10/128"], "wan", ["2001:db8:3::10/128"], "ipv6")
    p["management_path"].update(family="ipv6", source_cidrs=["2001:db8:1::20/128"], destination_address="2001:db8:1::1", destination_port=8443)
    yes.append(accepted("v6-only-management", p, f, "Direct management TCP uses chosen IPv6 address/8443; TLS authority remains unavailable."))
    for swapped in (False, True):
        p, f = base(); deny = deepcopy(p["rules"][0]); deny.update(id="deny-first", name="Overlapping deny", action="deny")
        p["rules"] = [p["rules"][0], deny] if swapped else [deny, p["rules"][0]]
        yes.append(accepted("allow-before-deny" if swapped else "deny-before-allow", p, f, "Rule-array order is semantic; labels/counts preserve complete expansions."))
    p, f = base(); p["rules"][0]["enabled"] = False
    yes.append(accepted("disabled", p, f, "Original intent retained, empty lowered arrays/labels and zero per-rule count."))
    p, f = base(); p["rules"] = []
    yes.append(accepted("no-access-rules", p, f, "Complete control/management/default-deny artifact is independently useful; no stub refusal."))
    p, f = base()
    text = 'Caf\u00e9 <>& \u2028\u2029 \U0001f642 "quote" \\'
    p["zones"][0]["name"] = text; p["services"][0]["name"] = text; p["rules"][0]["name"] = text
    yes.append(accepted("unicode-display", p, f, "Native PF exactly equals baseline; changed policy identity and escaped complete review text."))
    p, f = base(); p["rules"][0]["source"]["cidrs"] = ["192.0.2.0/25", "192.0.2.0/24"]
    yes.append(accepted("overlapping-intent", p, f, "Minimal disjoint normalized endpoints equal baseline; original overlap preserved in review."))
    p, f = base(); source_rule(p, "wan", ["0.0.0.0/0"], "lan", ["192.0.2.20/32"])
    yes.append(accepted("v4-transit-default", p, f, "Fixed unicast/local/protected/gateway exclusions; RFC1918 remote prefixes remain."))
    p, f = base(); source_rule(p, "wan", ["::/0"], "lan", ["2001:db8:1::20/128"], "ipv6")
    yes.append(accepted("v6-transit-default", p, f, "Mapped/compatible/link-local/site-local/multicast exclusions; ULA/documentation remain."))
    p, f = base(); source_rule(p, "wan", ["10.0.0.0/8"], "lan", ["192.0.2.20/32"])
    yes.append(accepted("private-transit-preserved", p, f, "No implicit RFC1918 WAN bogon ban."))
    p, f = base(); source_rule(p, "wan", ["fd00::/8"], "lan", ["2001:db8:1::20/128"], "ipv6")
    yes.append(accepted("ula-transit-preserved", p, f, "No implicit ULA ban."))
    p, f = base(); source_rule(p, "wan", ["203.0.113.0/25"], "lan", ["192.0.2.254/32"])
    yes.append(accepted("empty-gateway-destination", p, f, "Complete known exclusion is empty, not an invented unknown/exposure result."))
    p, f = base(); source_rule(p, "lan", ["192.0.2.1/32"], "wan", ["203.0.113.128/25"])
    yes.append(accepted("both-endpoints-empty", p, f, "Gateway source and protected destination are both removed; no access rules emitted."))
    p, f = base(); p["services"][0].update(protocol="udp", ports=[{"first": 53, "last": 54}])
    yes.append(accepted("udp-range", p, f, "One scalar destination-port range; no TCP flags and no generic passout."))
    for family, proto, typ in (("ipv4", "icmp", 8), ("ipv6", "icmp6", 128)):
        p, f = base(); p["services"][0].update(protocol=proto, ports=[], icmp_types=[typ])
        if family == "ipv6": source_rule(p, "lan", ["2001:db8:1::10/128"], "wan", ["2001:db8:3::10/128"], family)
        yes.append(accepted("echo4" if family == "ipv4" else "echo6", p, f, "Only request type/code0 creates state; reply follows stock state, no reverse initiation."))
    p, f = base(); p["rules"][0]["id"] = "r" + "a" * 29 + "-z"
    assert len(p["rules"][0]["id"]) == 32
    p["zones"][0]["id"] = "l" + "a" * 30 + "n"
    p["rules"][0]["source"]["zone_id"] = p["zones"][0]["id"]
    p["management_path"]["zone_id"] = p["zones"][0]["id"]; f["management_zone_id"] = p["zones"][0]["id"]
    yes.append(accepted("maximum-ids", p, f, "Full32-byte IDs preserved; ordinal tables below32 and labels/tags below64 bytes."))
    p, f = base(); f["interfaces"][0]["index"] = 4294967295
    yes.append(accepted("maximum-index", p, f, "Positive uint32 index is declared data; PF unchanged."))
    p, f = base(); raw = input_json(f); raw += " " * (65536 - len(raw.encode("utf-8")))
    yes.append(accepted("facts-exact-byte-cap", p, f, "Exactly64KiB raw JSON including legal trailing whitespace; same normalized facts.", raw))
    p, f = base(); v4_only(p, f)
    p["zones"][0]["networks"] = ["192.0.2.0/31"]
    f["interfaces"][0]["addresses"] = ["192.0.2.0/31"]
    f["additional_gateway_addresses"] = []
    f["routes"][-1]["prefix"] = "192.0.2.0/31"
    source_rule(p, "lan", ["192.0.2.1/32"], "wan", ["203.0.113.10/32"])
    p["management_path"].update(source_cidrs=["192.0.2.1/32"], destination_address="192.0.2.0")
    yes.append(accepted("slash31-hosts", p, f, "No inferred subnet network/broadcast exclusion for a supplied /31."))
    p, f = base(); v4_only(p, f)
    f["interfaces"][0]["addresses"] = ["192.0.2.1/32"]
    f["additional_gateway_addresses"] = []
    source_rule(p, "lan", ["192.0.2.0/32"], "wan", ["203.0.113.10/32"])
    yes.append(accepted("slash32-no-inferred-broadcast", p, f, "Subnet edges derive from supplied interface subnets, not arbitrary policy zone CIDRs."))

    def reject(case_id, edit, error, note):
        p, f = base(); edit(p, f); no.append(refused(case_id, p, f, error, note))
    p, f = base(); no.append(refused("malformed-facts", p, f, "ErrInput", "Malformed JSON.", "{"))
    reject("unknown-facts-field", lambda p, f: f.update(verified=True), "ErrInput", "No caller authority boolean.")
    reject("unknown-facts-profile", lambda p, f: f.update(profile="observed-static-v1"), "ErrInput", "Unknown profile cannot grant observation authority.")
    reject("nonzero-routing-domain", lambda p, f: f.update(routing_domain=1), "ErrInput", "Only routing domain zero.")
    reject("duplicate-index", lambda p, f: f["interfaces"][0].update(index=1), "ErrInput", "Distinct immutable declared interface indices.")
    reject("index-overflow", lambda p, f: f["interfaces"][0].update(index=4294967296), "ErrInput", "Positive uint32 bound.")
    reject("missing-required-link-local", lambda p, f: f["interfaces"][0]["addresses"].remove("fe80::1/64"), "ErrInput", "IPv6 zone requires its declared local-control address.")
    reject("link-local-prefix-outside-link", lambda p, f: f["interfaces"][0]["addresses"].__setitem__(2, "fe80::1/8"), "ErrInput", "Allowed LL exception subnet must fit fe80::/10.")
    reject("duplicate-address-across-interfaces", lambda p, f: f["interfaces"][1]["addresses"].__setitem__(2, "fe80::1/64"), "ErrInput", "No duplicate declared address across interfaces, even LL.")
    reject("interface-subnet-not-contained", lambda p, f: f["interfaces"][0]["addresses"].__setitem__(0, "192.0.2.1/16"), "ErrInput", "The whole subnet, not only its host, must fit zone intent.")
    reject("interface-network-address", lambda p, f: f["interfaces"][0]["addresses"].__setitem__(0, "192.0.2.0/24"), "ErrInput", "Actual /24 network host is excluded.")
    reject("ordinary-link-local-gateway", lambda p, f: f["additional_gateway_addresses"].append("fe80::9"), "ErrInput", "LL exception is interface control only.")
    reject("duplicate-route-prefix", lambda p, f: f["routes"].append({"prefix": "0.0.0.0/0", "interface": "em0"}), "ErrRoute", "Duplicate numeric route prefix is path refusal.")
    reject("unknown-route-interface", lambda p, f: f["routes"][0].update(interface="em9"), "ErrRoute", "Route cannot name an absent declared interface.")
    reject("missing-transit-route", lambda p, f: f["routes"].pop(0), "ErrRoute", "No containing numeric route.")
    reject("wrong-egress", lambda p, f: f["routes"][0].update(interface="em1"), "ErrRoute", "Most-specific container routes destination to wrong zone.")
    reject("intersecting-more-specific-egress", lambda p, f: f["routes"].append({"prefix": "203.0.113.64/26", "interface": "em1"}), "ErrRoute", "A different-interface subroute inside resulting /25 refuses.")
    reject("asymmetric-source-return", lambda p, f: f["routes"].append({"prefix": "192.0.2.128/25", "interface": "em0"}), "ErrRoute", "Declared symmetric source return path is required.")
    p, f = base()
    source_rule(p, "wan", ["203.0.113.0/25"], "lan", ["192.0.2.254/32"])
    f["routes"][0]["interface"] = "em1"
    no.append(refused("wrong-source-route-with-empty-destination", p, f, "ErrRoute", "The surviving transit source has the wrong return interface; an entirely excluded gateway destination cannot hide that path refusal."))
    p, f = base()
    source_rule(p, "lan", ["192.0.2.1/32"], "wan", ["203.0.113.10/32"])
    f["routes"][0]["interface"] = "em1"
    no.append(refused("wrong-destination-route-with-empty-source", p, f, "ErrRoute", "The surviving transit destination has the wrong egress; an entirely excluded gateway source cannot hide that path refusal."))
    reject("management-zone-mismatch", lambda p, f: f.update(management_zone_id="wan"), "ErrUnsupported", "Facts selection must match ManagementPath local zone.")
    reject("management-destination-not-owned", lambda p, f: p["management_path"].update(destination_address="192.0.2.20"), "ErrUnsupported", "Only an explicitly declared interface address.")
    reject("management-only-gateway-source", lambda p, f: p["management_path"].update(source_cidrs=["192.0.2.1/32"]), "ErrUnsupported", "No nonlocal source remains after exclusions.")
    reject("multiple-zone-interfaces", lambda p, f: p["zones"][0]["interfaces"].append("em2"), "ErrUnsupported", "Restricted single-interface zone; P-M01 itself permits the intent.")
    reject("same-zone", lambda p, f: p["rules"][0].update(destination={"zone_id": "lan", "cidrs": ["192.0.2.20/32"]}), "ErrUnsupported", "No assumption that local traffic traverses a gateway.")
    for disabled in (False, True):
        p, f = base(); p["rules"][0].update(log="bounded", enabled=not disabled)
        no.append(refused("disabled-bounded-log" if disabled else "bounded-log", p, f, "ErrUnsupported", "Logging policy is unsupported even in disabled intent."))
        p, f = base(); p["services"][0].update(protocol="icmp", ports=[], icmp_types=[0, 8]); p["rules"][0]["enabled"] = not disabled
        no.append(refused("disabled-non-echo-control" if disabled else "non-echo-control", p, f, "ErrUnsupported", "Referenced service contains unsupported control even when disabled."))
    p, f = base(); p["zones"][1]["networks"] = ["198.51.100.0/24"]
    f["interfaces"][1]["addresses"] = ["198.51.100.1/24"]
    source_rule(p, "wan", ["2001:db8:3::/64"], "lan", ["2001:db8:1::20/128"], "ipv6")
    no.append(refused("family-absent-on-interface", p, f, "ErrUnsupported", "Valid transit intent, no declared IPv6 source-interface family."))
    p, f = base(); raw = input_json(f); raw += " " * (65537 - len(raw.encode("utf-8")))
    no.append(refused("facts-byte-cap-plus-one", p, f, "ErrInput", "Exactly65537bytes, otherwise same valid JSON.", raw))
    p, f = base(); p["services"][0]["ports"] = [{"first": n, "last": n} for n in (443, 445, 447, 449)]
    original = p["rules"][0]
    original["source"]["cidrs"] = [f"192.0.2.{i}/32" for i in range(10, 26, 2)]
    original["destination"]["cidrs"] = [f"203.0.113.{i}/32" for i in range(10, 26, 2)]
    p["rules"] = [{**deepcopy(original), "id": f"large-{n}"} for n in range(9)]
    no.append(refused("native-rule-cap", p, f, "ErrBudget", "Nine times8sources*8destinations*4ranges*2legs=4608 access rules, before fixed rules; no partial output."))

    matrix = [
        {"id": "fresh-original-ingress", "given": "baseline explicit TCP SYN, no states", "expected": "matching ingress quick allow creates interface-bound stateA and compiler tag"},
        {"id": "fresh-original-egress", "given": "same tuple/tag, correct received-on and destination interface", "expected": "paired egress quick allow creates distinct interface-bound stateB"},
        {"id": "wrong-tag", "given": "fresh egress tuple without compiler tag, no matching state", "expected": "no paired allow; default deny"},
        {"id": "wrong-received-interface", "given": "tag present but received-on differs, no matching state", "expected": "no paired allow; default deny"},
        {"id": "reverse-ingress", "given": "valid reply with stateB present", "expected": "stock stateB lookup passes and reapplies its stored tag"},
        {"id": "reverse-egress", "given": "valid reply with stateA present", "expected": "stock stateA lookup passes on original interface"},
        {"id": "uninitiated-reverse", "given": "no states and no independent reverse permission", "expected": "default deny; no reply-derived fresh initiation"},
        {"id": "no-midstream-repair", "given": "TCP ACK with no matching state", "expected": "S/SA does not create replacement state; default deny"},
        {"id": "partial-state-reverse", "given": "one paired state missing and no independent matching fresh permission", "expected": "missing leg falls to normal rules/default deny; no implicit/sloppy repair"},
        {"id": "management-separation", "given": "broad access endpoint includes a gateway address", "expected": "gateway address removed; only exact fixed management/local-control allowance precedes gateway-destination block"},
        {"id": "gateway-spoof-before-nd", "given": "inbound gateway-local source, ordinary rule evaluation", "expected": "gateway-source quick block precedes every ND/MLD/management/access pass"},
        {"id": "dad-local", "given": "source::, ND135/code0 to permitted solicited-node scope on declared link", "expected": "narrow stateless control rule; stock PF/local receiver predicates and unrun qualification remain"},
        {"id": "related-controls", "given": "error corresponding to existing permitted state", "expected": "stock PF association precedes normal rules; closed error-code and fragmented-ND/complete-MLD guarantees are deferred"},
    ]
    # Cross-case independent relationships catch fixture-author mistakes.
    byid = {c["id"]: c for c in yes}
    baseline = byid["dual-stack-v4-flow"]["expected"]
    for case in ("set-permutations", "facts-exact-byte-cap"):
        assert byid[case]["expected"] == baseline
    assert byid["unicode-display"]["expected"]["pf_utf8"] == baseline["pf_utf8"]
    assert byid["unicode-display"]["expected"]["policy_revision"] != baseline["policy_revision"]
    assert byid["overlapping-intent"]["expected"]["pf_utf8"] == baseline["pf_utf8"]
    assert byid["allow-before-deny"]["expected"]["pf_utf8"] != byid["deny-before-allow"]["expected"]["pf_utf8"]
    return {"schema": "arxwall-filter-independent-v1", "compiler_profile": PROFILE,
            "scope": "Synthetic declared data; literal source compiler expectations, no native PF/traffic/authority proof.",
            "accepted": yes, "refused": no, "packet_matrix": matrix}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="create new literal JSON exclusively")
    parser.add_argument("--check", action="store_true", help="check retained literal reproducibility")
    args = parser.parse_args()
    if args.write == args.check:
        parser.error("choose exactly one of --write or --check")
    obj = fixtures()
    raw = (json.dumps(obj, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if args.write:
        with OUT.open("xb") as f:
            f.write(raw)
    else:
        assert OUT.read_bytes() == raw, "retained fixture differs from independent oracle"
    print(json.dumps({"accepted": len(obj["accepted"]), "refused": len(obj["refused"]),
                      "packet_matrix": len(obj["packet_matrix"]), "bytes": len(raw),
                      "sha256": sha256(raw).hexdigest()}))


if __name__ == "__main__":
    main()
