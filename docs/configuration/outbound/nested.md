### Structure

```json
{
  "type": "nested",
  "tag": "chain",

  "detour": "entry",
  "outbounds": [
    "exit-a",
    "exit-b"
  ],
  "providers": [],
  "default": "exit-a",

  ... // Selector Fields
}
```

A nested group chains two hops: every connection goes through `detour` (the entry) to the selected exit. It is a [Selector](/configuration/outbound/selector/) whose members are dialed through `detour`.

For each exit (static outbounds and provider nodes) the group registers a member outbound `<tag>@<group>` in the outbound manager. The outbound that actually dials, a copy of the exit with `detour` set to the entry, is built on the first connection or delay test through the member, so a provider with hundreds of nodes only costs a copy for each node that is used. A member is kept while its exit is the same outbound or has the same configuration, and rebuilt when a provider changes it. The original outbounds keep dialing directly.

An exit can be a group (selector, urltest, loadbalance...): each connection chains the node the group uses at that moment, and the copy is shared with the member of that node if it is also an exit. Groups that pick their node while dialing (`smart`) cannot be chained.

`direct` and `block` members are used as is. An exit whose configuration is unknown (endpoints, members of another nested group) cannot be copied onto the entry: its member refuses connections instead of dialing it directly.

When the group or `detour` falls back to `Compatible` (no usable member), the group blocks every connection, so the exit is never reached directly and the entry never sees the exit's traffic unwrapped.

### Clash API

The group is reported as a `Selector` so dashboards (metacubexd, zashboard, Yacd) can switch it, with `nested: true`, `detour` (the entry tag) and `detourNow` (the node the entry uses). Members report `nestedGroup` and `exit`, and their delay history is the delay of the whole chain. Members are listed in `/proxies` but not in `GLOBAL`.

Both `exit-a` and `exit-a@chain` select the same member.

### Fields

#### detour

==Required==

Tag of the entry outbound. Cannot be the group itself.

#### outbounds / providers / default / ...

See [Selector](/configuration/outbound/selector/). At least one of `outbounds` and `providers` is required.
