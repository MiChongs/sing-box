---
icon: material/new-box
---

### 结构

```json
{
  "type": "mieru",
  "tag": "mieru-in",

  ... // 监听字段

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

[mieru](https://github.com/enfein/mieru) 服务端。连接的用户名写入 `user`，可用于路由规则。

监听经过 sing-box 的监听器创建，`netns`、`bind_interface`、`routing_mark`、`reuse_addr`、`tcp_fast_open`、TCP keepalive 等 [监听字段](/zh/configuration/shared/listen/) 都生效。

### 字段

#### listen_port

监听端口。

`listen_port` 与 `listen_ports` 至少填一个。

#### listen_ports

监听端口范围列表，格式为 `起始-结束`。

#### transport

底层传输协议：`TCP`（默认）或 `UDP`。

#### users

==必填==

用户列表，每个用户需要 `name` 与 `password`。

#### traffic_pattern

流量模式，mieru 导出的 base64 字符串。必须与客户端一致。

#### mtu

UDP 传输的 MTU，范围 1280 到 1500。仅 `transport` 为 `UDP` 时可用。

#### user_hint_is_mandatory

要求客户端在握手中携带用户提示，拒绝不带提示的客户端（较旧的客户端）。可降低服务器逐个尝试用户的开销。

#### tcp_idle_timeout

TCP 底层连接的空闲超时，单位秒，至少 60。

默认由 mieru 决定。

### 监听字段

参阅 [监听字段](/zh/configuration/shared/listen/)。
