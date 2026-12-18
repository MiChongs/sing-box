---
icon: material/new-box
---

### Structure

```json
{
  "type": "mieru",
  "tag": "mieru-out",

  "server": "127.0.0.1",
  "server_port": 2999,
  "server_ports": [
    "3000-3010"
  ],
  "transport": "TCP",
  "username": "alice",
  "password": "8JCsPssfgS8tiRwiMlhARg==",
  "multiplexing": "MULTIPLEXING_LOW",
  "handshake_mode": "HANDSHAKE_NO_WAIT",
  "traffic_pattern": "",
  "mtu": 1400,
  "network": "tcp",

  ... // Dial Fields
}
```

[mieru](https://github.com/enfein/mieru) client, compatible with mieru nodes of mihomo and mbox.

Connections to the server (and the server lookup of the UDP transport) go through the sing-box dialer and DNS router: `detour`, `domain_resolver`, `bind_interface` and the other [Dial Fields](/configuration/shared/dial/) apply, so it can be the entry or an exit of a [nested](/configuration/outbound/nested/) group.

UDP traffic is carried as UDP associate inside mieru sessions, whatever the `transport`.

### Fields

#### server

==Required==

The server address.

#### server_port

The server port.

At least one of `server_port` and `server_ports` is required.

#### server_ports

Server port ranges in `begin-end` format, such as `3000-3010`. The client picks among these ports.

#### transport

The underlying transport: `TCP` (default) or `UDP`. Must match the server.

#### username

==Required==

The user name.

#### password

==Required==

The password.

#### multiplexing

Multiplexing level: `MULTIPLEXING_OFF`, `MULTIPLEXING_LOW`, `MULTIPLEXING_MIDDLE` or `MULTIPLEXING_HIGH`, or the short forms `off`, `low`, `middle`, `high`. `MULTIPLEXING_OFF` disables multiplexing.

mieru's default (`MULTIPLEXING_LOW`) is used if empty.

#### handshake_mode

Handshake mode: `HANDSHAKE_STANDARD` or `HANDSHAKE_NO_WAIT` (short forms `standard`, `no_wait`). `HANDSHAKE_NO_WAIT` sends data without waiting for the server, saving a round trip.

Requires server support.

#### traffic_pattern

Traffic pattern, the base64 string exported by mieru, which tunes padding, fragmentation and other network behavior. Must match the server.

#### mtu

MTU of the UDP transport, from 1280 to 1500. Only with `transport` `UDP`.

#### network

Enabled network: `tcp` or `udp`.

Both are enabled by default.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
