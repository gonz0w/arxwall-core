# Gateway draft review v1

This [management API](management-v1.md) operation evaluates supplied data
only. Use the normal backend observation credential, literal loopback Host
and browser-header restrictions. A planning credential is insufficient.
No request reads a live policy, executes a command, accesses a resolver,
stores a draft or creates a change plan. Responses are private and uncached.

## Exchange

GET `/api/v1/gateway-review` returns version 1 and a `draft` containing
all 23 fields with sample values. It has no review rows. POST to the same
path with the draft object alone, `Content-Type: application/json`,
`X-Arxwall-Request: 1` and an explicit length from 1 to 8192 bytes.
Neither operation accepts a query, transfer encoding or content encoding.

Use each exact field once. Values are printable ASCII strings up to 512
characters, including the version string. Use empty strings for unused fields.
The [CLI and Console guide](../engineering/gateway-setup.md) gives examples.

| Fields | Values |
| --- | --- |
| `version` | `1` |
| `wan`, `lan`, `dmz` | Distinct active interface names, starting with a lowercase letter and ending with a digit. Up to 15 lowercase letters and digits. Loopback is excluded. |
| `wan_mode`, `wan_addr`, `next_hop` | `dhcp` with optional known host/prefix and no next hop, or `static` with host/prefix and another usable host on that network |
| `dmz_mode`, `tag` | `physical` with a third interface, `tagged` on LAN with tag 1–4094, or `off`. No DMZ rows when off. |
| `lan_addr`, `dmz_addr` | Internal gateway IPv4 host/prefix. All IPv4 interfaces use /8 through /30. |
| `lan_pool`, `dmz_pool` | Blank for offsets 100–199 or usable hosts on smaller networks. Custom start-end pairs must exclude the gateway. |
| `lan_fixed`, `dmz_fixed` | Comma-separated static IPs or IP=MAC reservations. Distinct usable hosts and unique unicast MACs. |
| `lease` | Whole hours, 1–168 |
| `dns`, `forwarders` | `local` without forwarders or `forward` with one or two distinct IPv4 endpoints. Exclude or reserve any forwarder inside a dynamic pool. |
| `routes`, `vpn` | Comma-separated additional aligned network prefixes. Omit default and directly attached routes. |
| `delegation` | Blank disables IPv6 transit. Otherwise use an aligned 2000::/3 delegation from /32 through /63, or /64 for LAN alone. |
| `lan_dmz`, `dmz_web` | `allow` or `deny` for LAN initiation. `web` or `deny` for new DMZ Internet connections. |

## Response

Malformed or ambiguous input returns 400. For a complete draft the 200
response echoes the exact input and includes an `errors` object keyed
by field. Any error withholds the entire proposed configuration. An empty
error object returns the LAN and optional DMZ in `zones`, plus `uplink`,
`resolver`, `nat`, `access` and `notes`. Each zone names its interface,
network, gateway, remaining pool, fixed entries, DNS, NTP and IPv6 prefix
or Off. Each access row gives the source, destination and proposed decision.
These are review strings. Never translate the response directly into
native configuration. A successful review establishes neither link
readiness nor authorization to make changes.
