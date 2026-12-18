---
icon: material/memory
---

# eBPF

!!! quote "Changes in sing-box 1.15.0"

    The eBPF inbound is experimental. It is available only in Linux and Android
    builds compiled with `with_ebpf`.

The eBPF inbound transparently sends selected local or downstream TCP/UDP
traffic into the normal sing-box routing pipeline. It creates and removes its
own kernel network state and does not use [Listen Fields](/configuration/shared/listen/).

## Example

Local interception with the default cgroup data plane:

```json
{
  "type": "ebpf",
  "tag": "ebpf-in",
  "network": ["tcp", "udp"],
  "local": {
    "enabled": true,
    "data_plane": "cgroup",
    "dns_mode": "respect_policy",
    "bypass_private_address": true,
    "bypass_exclude": ["100.64.0.0/10"]
  }
}
```

To intercept downstream clients as well, add a shared path and replace the
interface name:

```json
{
  "shared": {
    "enabled": true,
    "data_plane": "packet_rewrite",
    "interface": ["wlan1"],
    "dns_mode": "respect_policy",
    "bypass_private_address": true,
    "bypass_exclude": ["fd7a:115c:a1e0::/48"]
  }
}
```

## Data planes

| Path | Data plane | Use |
| --- | --- | --- |
| local | `cgroup` (default) | Intercepts this host's sockets in a cgroup v2 hierarchy without following an interface. |
| local | `socket_assign` | Intercepts this host's packets on the current default interface. |
| shared | `packet_rewrite` (default) | Rewrites packets on Ethernet-framed downstream interfaces and restores replies. |
| shared | `socket_assign` | Assigns packets to transparent listeners; also supports raw-IP, PPP and tunnel links. |

Use the defaults unless the target kernel or link type requires another path.
See [eBPF kernel requirements](/manual/misc/ebpf-kernel-requirements/) for the
exact capability and interface differences.

For standard Linux and OpenWrt, the runtime needs a matching kernel BPF/TC
configuration and root or equivalent capabilities; OpenWrt kernel modules must
be built for the exact target kernel. For root Android, SELinux policy, cgroup2,
bpffs/netd coexistence, and vendor interface framing are additional constraints.
The binary does not require `bpftool`, `tc`, `ip`, libbpf, or clang at runtime,
and a successful non-attaching probe does not replace a real startup test.

## Fields

### network

Enabled transport protocols: `tcp`, `udp`, or both. Both are enabled by default.

### udp_timeout

UDP session timeout. Default is `5m`. A JSON number is interpreted as seconds
for compatibility; duration strings such as `30s` and `5m` are also accepted.
The value must be at least `5s` and is rounded up to whole seconds for the
kernel data plane.

### udp_fragment

Allow transparent UDP listeners to fragment oversized datagrams before they
are returned through the eBPF inbound. The default is `false`. This applies to
the generated proxy-side UDP reply path; it does not make fragmented packets
arriving at an interception hook eligible for interception. IPv4 fragments and
non-atomic IPv6 fragments still bypass when a complete transport tuple is not
available.

### tc_priority

TC filter priority from 1 through 65535. Default is `1`. Change it only when
coordinating with other filters. The default permits TCX when supported; a
custom priority uses `clsact` so numeric ordering remains meaningful.

### fakeip_icmp

| Value | Behavior |
| --- | --- |
| `off` | Do not answer ICMP Echo Requests to FakeIP addresses. Default. |
| `reply` | Synthesize a local Echo Reply for safe, unfragmented requests to a configured FakeIP prefix. |

The reply only proves that this host answered; it does not measure the mapped
destination. Local `cgroup` has no packet hook and cannot answer local ICMP.
Local `socket_assign` and either shared data plane can answer traffic on their own paths.

### Independent mechanism selection

`cgroup` and `packet_rewrite` are compatibility-oriented.
`socket_assign` is experimental and requires more kernel capabilities; it
preserves TCP **and** UDP tuples in a private namespace. Migrate the old local
name `tc` to `socket_assign`; it is not an alias.

| Local | Shared | Mechanisms |
| --- | --- | --- |
| cgroup | packet_rewrite | Socket-address + Ethernet packet rewrite; no assignment namespace |
| cgroup | socket_assign | cgroup hooks + independent shared assignment namespace |
| socket_assign | packet_rewrite | Local assignment namespace + independent shared rewrite |
| socket_assign | socket_assign | One assignment engine/namespace, independent scope policies |

Either scope can run alone. TCP/UDP selection applies to enabled scopes;
IPv6 is independent per scope. Disabled paths cannot enable another path's
IPv6 listener or change its policy. Optional cgroup self-bypass/process
tracking is not a mandatory dependency of socket assignment. Missing
capabilities fail startup explicitly; no mechanism silently changes.

## local

### local.enabled

Enables interception of traffic generated on this host. If neither local nor
shared has an explicit `enabled` field, local is enabled and shared is disabled.
Once either field is explicit, omitted paths are disabled.

### local.data_plane

`cgroup` (default) or `socket_assign`. The TC path follows the current default interface;
the cgroup path follows the selected cgroup v2 subtree.

### local.cgroup_path

Absolute cgroup v2 subtree used by the `cgroup` data plane. When omitted, the
visible cgroup v2 root and its descendants are intercepted.

Sockets bound to an interface, such as the ones systemd-resolved uses for its
DNS servers, are intercepted as well. Their route lookups require the bound
interface, so sing-box installs the redirect prefixes as local routes
(protocol 83 in table `local`) on every interface that is up and has an address
of the matching family, and updates them as interfaces and addresses change.

sing-box prefers multi-program attachment and falls back to legacy exclusive
attachment only for compatible errors.

On Android 15 and later, netd keeps a pass-through placeholder on the connect,
sendmsg and recvmsg hooks of the cgroup v2 root in single-program mode, which
blocks multi-program attachment to those hooks in every cgroup. sing-box
replaces the placeholder while the inbound runs and restores it when the
inbound stops; the API reports this as attach mode `legacy_netd_replace`. While
the inbound holds these hooks, eBPF process tracking and a second inbound using
the cgroup data plane cannot attach to them, so process lookup falls back to
userspace search. netd's socket-release program is never replaced, so UDP
cleanup uses the bounded LRU fallback on such devices.

Any other program holding a hook exclusively is kept, and startup fails with an
error naming it. Use local `socket_assign` in that case.

### local.netns_filter

Restrict local interception to sockets in the same network namespace as the
inbound's regular listeners. Disabled by default. Supported with `cgroup` and
`socket_assign`; the private TC delivery namespace is not used for comparison.

Enabling this option requires `bpf_get_netns_cookie` for the selected hook
(`cgroup` socket-address or TC classifier) and `SO_NETNS_COOKIE` support (Linux
5.7 or a kernel with the corresponding backport). If either capability is
unavailable, startup fails rather than applying interception without the
namespace filter.

### local.dns_mode

| Value | Behavior for destination port 53 |
| --- | --- |
| `hijack` | Intercept before UID/package selection. |
| `respect_policy` | Apply UID/package selection first, then intercept. Default. |
| `off` | Bypass. |

With `hijack`, port 53 is a global DNS control-plane rule: it remains intercepted
even when `include_uid`, `include_package`, or another selector would otherwise
pass the socket. Those selectors still apply to ordinary non-DNS traffic, so
`hijack` does not disable package filtering or turn it into a global intercept.
For example, this is valid and intercepts DNS from every socket while selecting
only the listed package for other ports:

```json
{
  "dns_mode": "hijack",
  "include_package": ["org.example.browser"]
}
```

`respect_policy` applies the UID/package selection before the port-53 rule.
This option applies only to enabled TCP/UDP traffic; it does not detect DoH or
DoT.

### local.ipv6

Enables local IPv6 interception. Default is `true`.

### local.bypass_private_address

Bypasses private and special-use destinations. Default is `true`.

### local.bypass_exclude

CIDR prefixes that are force-intercepted ahead of every bypass decision,
even when `local.bypass_private_address`, `local.bypass_port`, or another
bypass rule would otherwise pass them in kernel. The kernel checks the
force-intercept prefix before all bypass checks.

Multiple IPv4 and IPv6 prefixes are supported. Local and shared sets are
independent, and can coexist with FakeIP prefixes. Duplicate prefixes are
normalized; a local force prefix never forces the shared path. `fakeip_icmp: reply` answers only the fake-ip range.

Typical use: keep a VPN/CGNAT range such as Tailscale's `100.64.0.0/10` (and
IPv6 `fd7a:115c:a1e0::/48`) intercepted so tailnet traffic can reach a
`tailscale` outbound node instead of being passed straight to the kernel.

### local.bypass_mark

Bypass local flows whose packet mark matches `(mark & mask) == mark`. Specify a
list of objects with 32-bit `mark` and non-zero `mask` values; hexadecimal
strings are accepted. This policy runs before the regular local interception
policy and applies to both `cgroup` (`SO_MARK`) and `socket_assign` (TC skb
mark). It does not apply to shared/forwarded traffic. Use a mask to avoid
colliding with unrelated routing or firewall mark bits; mark allocation remains
the operator's responsibility. The cgroup path requires `bpf_getsockopt` for
socket-address programs (Linux 5.8 or a kernel with the corresponding backport);
if unavailable, startup fails only when this option is configured. TC reads the
existing skb mark and adds no helper requirement.

### local.bypass_rule_set

Rule sets whose matching traffic bypasses the proxy: it leaves directly instead
of being routed. Every rule type is supported and matches exactly as in a route
rule. This policy is independent from `shared.bypass_rule_set`.

Each rule is enforced at the cheapest layer that can decide it exactly:

* A rule whose only condition is the destination address (`ip_cidr` and the
  domain items `domain`, `domain_suffix`, `domain_keyword`, `domain_regex`,
  AdGuard domains, which a rule ORs together; logical `or` rules are split the
  same way) is enforced by the kernel. Its CIDRs go into the data plane's
  bypass map directly. Its domains are learned: when sing-box's DNS answers a
  matching name with real A/AAAA records, those addresses are added to the
  same map for the record TTL (at least 1 minute, at most 1 hour, up to 16384
  addresses per scope), so later connections never enter sing-box. Bypassing
  an address bypasses every site behind it, so only addresses exclusive to
  matching domains are learned: an address that sing-box DNS also returned
  for any other name (a CDN edge serving many sites) is treated as shared for
  24 hours, withdrawn from the kernel before that answer reaches its client,
  and decided per connection in userspace instead.
* Any other rule (ports, `network`, process, package or user, source address,
  logical `and`, `invert`, or an address condition combined with any of these)
  cannot be decided before the connection exists. Such connections are
  intercepted and matched in userspace against the whole rule set before any
  route rule, with the process and the domain the connection names: the FakeIP
  domain, else the sniffed TLS/HTTP/QUIC host, else (for connections carrying
  no host) the DNS-mapped or learned domain. An address-derived domain never
  overrides a sniffed host, because a shared address maps back to whichever
  site resolved it last. A match leaves through a built-in direct outbound, still visible in
  the Clash API with rule `ebpf local.bypass_rule_set`.

Userspace matching also covers the first connections made before a learned
address reaches the kernel and domains resolved without sing-box (for example
DNS-over-HTTPS in the application). Domain learning only sees DNS that sing-box
answers, so `dns_mode: hijack` gives the best coverage: an address shared with
a site resolved elsewhere cannot be recognized as shared, which is why learned
addresses expire with their TTL. A domain answered with
a FakeIP address is never learned, since the FakeIP range stays intercepted:
return real addresses for such domains through a DNS rule if they should
bypass in the kernel.

The kernel policy is updated transactionally across the active local
backends. Rule-set callbacks and learned addresses only queue a change; the
policy worker coalesces bursts and performs the kernel map transaction outside
the callback.

### local.include_uid

UIDs to intercept. Any include UID, range, or package makes unmatched UIDs
bypass by default.

### local.include_uid_range

UID ranges to intercept, in inclusive `start:end` form.

### local.exclude_uid

UIDs to bypass. Exclude policy takes precedence over include policy.

### local.exclude_uid_range

UID ranges to bypass, in inclusive `start:end` form.

### local.include_android_user

Android user IDs to intercept. Android only.

### local.include_package

Android packages whose resolved UIDs are intercepted. Android only.

### local.exclude_package

Android packages whose resolved UIDs bypass interception. Android only. Shared
UID packages and work delegated to another system UID cannot be distinguished
by the originating package name.

### local.bypass_port

Destination ports to bypass. FakeIP force interception and DNS mode take
precedence; configuring port 53 therefore emits a warning.

### local.bypass_port_range

Destination port ranges to bypass, in inclusive `start:end` form.

## shared

### shared.enabled

Enables interception of traffic arriving from configured downstream interfaces.

### shared.default_interface

Allows a configured shared interface to remain attached while it is also the
current default upstream interface. Disabled by default.

Enable this for a single-interface gateway where clients and the upstream
router share one interface and clients use this host as their gateway and DNS
server. The shared path still handles only packets arriving from other devices;
local traffic remains governed by `local`. When local and shared
`socket_assign` use the same interface, the runtime combines their egress and
ingress roles in one attachment. Shared `packet_rewrite` instead uses
independently owned TC filters. Both combinations retain independent local and
shared policies.

This option does not enable IP forwarding, same-interface firewall forwarding,
NAT, DHCP, IPv6 router advertisements, or hotspot services. In particular,
bypassed IPv4 traffic normally needs SNAT/masquerade in this setup so its
reply returns through this host and the client is not redirected to the upstream
router. The Wi-Fi access point must also allow communication between clients.

An Android device that reuses `wlan0` for a hotspot while Wi-Fi client mode is
off usually does not need this option: its default upstream is then a cellular
interface and `wlan0` is an ordinary downstream interface. Newer devices that
use `wlan2`, `wlan3`, or another dedicated hotspot interface do not need it
either.

### shared.data_plane

`packet_rewrite` (default) or `socket_assign`. `packet_rewrite` requires
Ethernet framing; use `socket_assign` for raw-IP, PPP/PPPoE and supported tunnel
links. Local and shared data planes are selected independently.

Local and shared `socket_assign` use a private network namespace for **both TCP
and UDP**, including transparent UDP reply sockets. Neither protocol rewrites
IP addresses or ports. Proxy outbound dialing, local cgroup listeners and
`packet_rewrite` stay on their existing paths. This isolates listeners from
host NAT state and occupied host ports. It requires netns/veth support and
permission to create and enter a namespace; see [kernel requirements](../../manual/misc/ebpf-kernel-requirements.md).

### shared.dns_mode

Uses the same values as `local.dns_mode`. `respect_policy` applies source CIDR
and MAC selection before intercepting port 53.

### shared.interface

==Required when shared interception is enabled==

Downstream interfaces where client traffic enters. Multiple names are allowed.
Missing interfaces are retried; an interface is excluded while it is the current
default upstream and restored when it becomes downstream again, unless
`shared.default_interface` is enabled. Loopback is not accepted.

### shared.ipv6

Enables shared IPv6 interception. Default is `true`. This does not configure
client addresses, router advertisements, forwarding or upstream IPv6 routing.

### shared.bypass_private_address

Bypasses private and special-use destinations. Default is `true`.

### shared.bypass_exclude

Like `local.bypass_exclude`, but for the shared data plane: CIDR prefixes
that are force-intercepted ahead of every shared bypass decision. Multiple IPv4
and IPv6 prefixes are accepted. The set is independent from the FakeIP
prefixes; overlapping prefixes are resolved by the normal final-action policy.

### shared.bypass_rule_set

Same as `local.bypass_rule_set`, for the shared data plane: kernel-enforced
CIDRs and learned addresses bypass it, and every other rule is matched in
userspace for intercepted clients, whose matching connections are then made
directly by this device. This policy is independent from
`local.bypass_rule_set` and is updated transactionally across the active
shared backends.

### shared.include_source_cidr

Client source CIDRs to intercept. When source CIDR and/or MAC include lists are
configured, a source matching either include list is selected; unmatched
sources bypass.

### shared.exclude_source_cidr

Client source CIDRs to bypass. Exclude policy takes precedence.

### shared.include_mac_address

48-bit source MAC addresses to intercept. Ethernet-framed interfaces only. MAC
and CIDR includes are alternatives (OR), not a combined requirement.

### shared.exclude_mac_address

48-bit source MAC addresses to bypass. Ethernet-framed interfaces only. A
matching CIDR or MAC exclude always wins over every include selector.

### shared.bypass_port

Destination ports to bypass. FakeIP and DNS precedence is the same as local.

### shared.bypass_port_range

Destination port ranges to bypass, in inclusive `start:end` form.

!!! note

    Shared mode does not provide forwarding, NAT, DHCP, IPv6 router
    advertisements, or hotspot management. Configure them in the operating
    system.

## Policy order

Safety and service-traffic bypasses run first. FakeIP prefixes then force
interception. DNS mode and local UID/shared source selection run before port,
private-address, and the path-specific rule-set bypass. Path-specific rule-set
policies remain independent. Shared CIDR and MAC includes are OR'ed;
any matching exclude selector takes precedence.

## Diagnostics

- `sing-box tools ebpf status` performs a non-attaching kernel and object-load
  preflight for the selected data planes.
- `sing-box api ebpf` reads attachments, recovery state, active programs, map
  occupancy, resource use, UDP/session statistics, fragment/pass counters, and
  failures from a running instance. For local cgroup it also reports the
  effective attach, UDP cleanup, socket-storage, and time-source modes and the
  UDP socket-release path after fallback. It requires the
  [sing-box API service](/configuration/service/api/).

For local socket assignment and shared `socket_assign`, the response also reports the effective
TCX/clsact attachment mode, SOCKMAP/direct listener lookup, delivery interface,
policy-routing values, active/retired resource counts, health/reconcile times,
and a network generation that increments at managed handover boundaries.

The local self-bypass fields report decision, producer, visibility, cleanup,
reclaim, and attachment independently. Local cgroup prefers
`selfBypass.decision=direct_tgid` with no per-socket producer or
cleanup. If the direct object does not load, local cgroup uses the cookie
fallback. Local socket assignment first tries `sk_storage` visibility with a
cookie shadow; if its representative TC object does not load, visibility is
`cookie_hash`. The producer is
`cgroup_sock_create`, `cgroup_addr`, or `userspace_control`, while cleanup is
`sk_storage`, `socket_release`, or `userspace_unregister`. Attachment is `bpf_link`,
`legacy_attach`, `mixed`, or `none`. `selfBypass.fallbackReason`
explains a capability or object-load fallback. `proc_fd_reclaim` is reported by
`selfBypass.reclaim` only as map-full recovery; its attempts,
reclaimed sockets, failures, and last run have separate diagnostic fields.
Userspace storage write failures and cookie fallbacks also have separate
diagnostic counters.
The implementation does not use `SO_MARK`; it avoids conflicts with Android
`netd`, policy routing, and firewall marks. When cgroup hooks are unavailable,
the userspace socket-cookie map is used as the compatibility fallback.

The diagnostics response carries a response-level `schemaVersion`, including
when no eBPF inbound is running. Clients should use that value to version the
whole response.

Schema 31 groups fields by responsibility: `local`, `shared`, `selfBypass`,
`tc` (including `assignment` and `returns`), `udp`, `recovery`, and `policy`.
Update API clients and the dashboard together with the server. This changes
the diagnostics API, not inbound configuration or traffic policy.

Runtime diagnostics distinguish `recovery.currentIssue` from historical warnings and
report sampled assignment/return-route peaks without extra scans. Deep map
inspection includes allocation mode, occupancy applicability, and shared
socket metadata categories. Self-bypass fallback attempts explain selection;
only the effective backend fields describe the active path.

See [eBPF troubleshooting](/manual/misc/ebpf-troubleshooting/) for commands and
counter interpretation.

## Limitations

- Only one eBPF inbound per sing-box instance may enable local interception;
  additional eBPF inbounds must be shared-only.
- Fragmented IPv4 and non-atomic IPv6 datagrams bypass interception because a
  complete transport tuple is unavailable. IPv6 atomic fragments are processed.
- Network changes trigger attachment and managed-state reconciliation, but the
  operating system remains responsible for upstream connectivity and tethering.
