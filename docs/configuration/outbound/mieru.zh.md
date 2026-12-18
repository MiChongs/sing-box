---
icon: material/new-box
---

### 结构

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

  ... // 拨号字段
}
```

[mieru](https://github.com/enfein/mieru) 客户端，与 mihomo 和 mbox 的 mieru 节点互通。

连接服务器（以及 UDP 传输解析服务器域名）都经过 sing-box 的拨号器和 DNS 路由：`detour`、`domain_resolver`、`bind_interface` 等 [拨号字段](/zh/configuration/shared/dial/) 都生效，因此可以作为 [nested](/zh/configuration/outbound/nested/) 组的入口或出口。

UDP 流量以 UDP associate 承载在 mieru 会话中，与 `transport` 无关。

### 字段

#### server

==必填==

服务器地址。

#### server_port

服务器端口。

`server_port` 与 `server_ports` 至少填一个。

#### server_ports

服务器端口范围列表，格式为 `起始-结束`，例如 `3000-3010`。客户端在这些端口中挑选连接。

#### transport

底层传输协议：`TCP`（默认）或 `UDP`。必须与服务器一致。

#### username

==必填==

用户名。

#### password

==必填==

密码。

#### multiplexing

多路复用级别：`MULTIPLEXING_OFF`、`MULTIPLEXING_LOW`、`MULTIPLEXING_MIDDLE`、`MULTIPLEXING_HIGH`，也可简写为 `off`、`low`、`middle`、`high`。`MULTIPLEXING_OFF` 关闭多路复用。

默认由 mieru 决定（`MULTIPLEXING_LOW`）。

#### handshake_mode

握手模式：`HANDSHAKE_STANDARD` 或 `HANDSHAKE_NO_WAIT`（可简写为 `standard`、`no_wait`）。`HANDSHAKE_NO_WAIT` 不等待服务器确认即发送数据，节省一个往返。

需要服务器支持。

#### traffic_pattern

流量模式，mieru 导出的 base64 字符串，用于调整填充、分片等网络行为。必须与服务器一致。

#### mtu

UDP 传输的 MTU，范围 1280 到 1500。仅 `transport` 为 `UDP` 时可用。

#### network

启用的网络协议：`tcp` 或 `udp`。

默认两者都启用。

### 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。
