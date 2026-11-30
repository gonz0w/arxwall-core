#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Freeze framing from existing independent policy/PF literals, without Go."""
import hashlib
import json
from pathlib import Path
import struct


def frame(magic, parts):
    return magic + struct.pack(">" + "I" * len(parts), *(len(p) for p in parts)) + b"".join(parts)


def vectors():
    root = Path(__file__).resolve().parent.parent
    source = json.loads((root / "internal/policy/testdata/publication-independent.json").read_text())
    selected = {"tcp-port-remap", "mixed-publication-and-snat", "independent-ipv6"}
    result = []
    for item in source["accepted"]:
        if item["id"] not in selected:
            continue
        expect = item["expected"]
        request = frame(b"ARXCQ01\n", [item["policy_json"].encode(), item["facts_json"].encode()])
        reply = frame(b"ARXCB01\n", [expect["candidate_canonical_utf8"].encode(),
                                     item["facts_json"].encode(), expect["pf_utf8"].encode(),
                                     expect["canonical_utf8"].encode()])
        result.append({"id": item["id"], "request_header_hex": request[:16].hex(),
                       "reply_header_hex": reply[:24].hex(),
                       "request_sha256": hashlib.sha256(request).hexdigest(),
                       "reply_sha256": hashlib.sha256(reply).hexdigest()})
    return result


if __name__ == "__main__":
    print(json.dumps(vectors(), indent=2))
