---
icon: material/new-box
---

### Structure

```json
{
  "type": "mieru",
  "tag": "mieru-in",

  ... // Listen Fields

  "listen_ports": [
    "3000-3010"
  ],
  "transport": "TCP",
  "users": [
    {
      "name": "alice",
      "password": "8JCsPssfgS8tiRwiMlhARg=="
    }
  ],
  "traffic_pattern": "",
  "mtu": 1400,
  "user_hint_is_mandatory": false,
  "tcp_idle_timeout": 0
}
```

[mieru](https://github.com/enfein/mieru) server. The user name of a connection is set as `user`, usable in route rules.

Sockets are created by the sing-box listener, so `netns`, `bind_interface`, `routing_mark`, `reuse_addr`, `tcp_fast_open`, TCP keepalive and the other [Listen Fields](/configuration/shared/listen/) apply.

### Fields

#### listen_port

The listen port.

At least one of `listen_port` and `listen_ports` is required.

#### listen_ports

Listen port ranges in `begin-end` format.

#### transport

The underlying transport: `TCP` (default) or `UDP`.

#### users

==Required==

Users, each with `name` and `password`.

#### traffic_pattern

Traffic pattern, the base64 string exported by mieru. Must match the clients.

#### mtu

MTU of the UDP transport, from 1280 to 1500. Only with `transport` `UDP`.

#### user_hint_is_mandatory

Require clients to send a user hint in the handshake, rejecting clients without it (older clients). Saves the server from trying every user.

#### tcp_idle_timeout

Idle timeout of TCP underlay connections in seconds, at least 60.

mieru's default is used if empty.

### Listen Fields

See [Listen Fields](/configuration/shared/listen/) for details.
