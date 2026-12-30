# sing-box（xiaobaf14g）

[![Latest Release](https://img.shields.io/github/v/release/MiChongs/sing-box?include_prereleases&sort=semver)](https://github.com/MiChongs/sing-box/releases)
[![Release Workflow](https://github.com/MiChongs/sing-box/actions/workflows/xiaobaf14g-release.yml/badge.svg?branch=xiaobaf14g-testing)](https://github.com/MiChongs/sing-box/actions/workflows/xiaobaf14g-release.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/MiChongs/sing-box?filename=go.mod)](go.mod)
[![License](https://img.shields.io/github/license/MiChongs/sing-box)](LICENSE)
[![Last Commit](https://img.shields.io/github/last-commit/MiChongs/sing-box/xiaobaf14g-testing)](https://github.com/MiChongs/sing-box/commits/xiaobaf14g-testing)
[![Code Size](https://img.shields.io/github/languages/code-size/MiChongs/sing-box)](https://github.com/MiChongs/sing-box)

本项目是 [sing-box](https://github.com/SagerNet/sing-box) 的衍生版本，基于 [reF1nd/sing-box](https://github.com/reF1nd/sing-box) 维护。在兼容上游配置格式的前提下，本分支新增 Smart 出站组、XHTTP 传输、VLESS Encryption、QUICX、Nowhere、AnyX（含 PseudoVPN 三层透传）与 mieru 协议、幻影 TLS、nested 嵌套代理组以及 EasyTier 端点，增强了订阅 Provider，扩展了 Clash API，并为 Windows、Linux、macOS、FreeBSD 与 Android 提供命令行程序的发布构建，SFA、SFW、SFL 图形客户端按需构建。当前同步至上游 sing-box 1.15.0-beta.7。

完整文档：<https://michongs.github.io/sing-box/>（[简体中文](https://michongs.github.io/sing-box/zh-Hans/docs/) · [English](https://michongs.github.io/sing-box/en/docs/)）

## 目录

- [分支关系与功能来源](#分支关系与功能来源)
- [Smart 出站组](#smart-出站组)
- [XHTTP 传输](#xhttp-传输)
- [VLESS Encryption](#vless-encryption)
- [QUICX 协议](#quicx-协议)
- [Nowhere 协议](#nowhere-协议)
- [AnyX 协议与 PseudoVPN](#anyx-协议与-pseudovpn)
- [mieru 协议](#mieru-协议)
- [nested 嵌套代理组](#nested-嵌套代理组)
- [EasyTier 端点](#easytier-端点)
- [eBPF 入站](#ebpf-入站)
- [域名解析与分流](#域名解析与分流)
- [TCP 并发拨号](#tcp-并发拨号)
- [订阅 Provider 扩展](#订阅-provider-扩展)
- [Clash API 扩展](#clash-api-扩展)
- [其他改进](#其他改进)
- [继承自 reF1nd 的功能](#继承自-ref1nd-的功能)
- [发布产物](#发布产物)
- [图形客户端](#图形客户端)
- [从源码构建](#从源码构建)
- [文档](#文档)
- [许可证](#许可证)

## 分支关系与功能来源

代码沿 SagerNet/sing-box、reF1nd/sing-box、本分支（`xiaobaf14g-testing`）的顺序演进，并定期同步上游变更。下表列出相对于 SagerNet 上游的主要功能差异及其来源。

| 功能 | 来源 | 构建标记 |
|---|---|---|
| Smart 出站组 | 本分支 | 无需 |
| XHTTP 传输 | 本分支 | `with_xhttp`（默认启用） |
| VLESS Encryption（`mlkem768x25519plus`）及其上的 XTLS Vision | 本分支 | 无需 |
| QUICX 入站与出站；QUIC 丢包检测自适应乱序 | [BanYeHanFeng/sing-box](https://github.com/BanYeHanFeng/sing-box)、[BanYeHanFeng/quic-go](https://github.com/BanYeHanFeng/quic-go) | `with_quic`（默认启用） |
| Nowhere 2.1 入站与出站（含 Morph、Portal 链式转发） | [ohmycggk/sing-box](https://github.com/ohmycggk/sing-box) | 无需；QUIC carrier 需 `with_quic`（默认启用） |
| AnyX 入站与出站、PseudoVPN 三层透传 | 本分支 | 无需 |
| mieru 入站与出站 | 本分支，参照 [enfein/mbox](https://github.com/enfein/mbox) | 无需 |
| 幻影 TLS（`phantom`） | 本分支 | 无需 |
| `nested` 嵌套代理组 | 本分支 | 无需 |
| EasyTier 端点与 Magic DNS | 本分支 | `with_easytier`（实验性，默认不启用） |
| Clash API 扩展：规则命中统计、Smart 管理接口、nested 组适配 | 本分支 | `with_clash_api`（默认启用） |
| eBPF 入站 | reF1nd；本分支改用 [MiChongs/sing-ebpf](https://github.com/MiChongs/sing-ebpf) | `with_ebpf`（默认不启用） |
| 订阅 Provider | reF1nd；`provider_domain_resolver`、全协议 `override_dialer`、`use_anyx` 由本分支新增 | 无需 |
| URLTest 故障转移、`loadbalance` 出站组、`pass` 出站 | reF1nd | 无需 |
| TLS `server_names` 与 `reject_unknown_sni`、TCP Keep-Alive 选项、DNS 缓存选项 | reF1nd | 无需 |

## Smart 出站组

`smart` 出站组为每一条连接单独挑选节点：先从目标得出服务键（命中的路由规则、通配主机或 ASN），过滤掉健康检查失败、被封锁或有出口嫌疑的成员，再在服务池里按“可靠性优先”的综合分选出主选节点，并分轮拨号。评分与选择沿用 [honk](https://github.com/daeuniverse/honk) 的 Score 策略，服务识别、封锁、探测与收敛沿用 [vernesong/mihomo](https://github.com/vernesong/mihomo) 的 Smart 组。学到的数据保存在缓存文件（`experimental.cache_file`）中，重启后继续使用。

- **在任节点与收敛**：每个服务保留一个在任节点，只有挑战者在成熟数据上证明更好、或在任节点失败时才更换；主选失败由备用节点接通时，备用节点成为在任节点。
- **封锁与探测**：连接结束时判定成功、失败或“说明不了什么”，据此更新评分与按网站的封锁记录，必要时发起响应探测；多数节点对同一网站失败时判定为网站本身的问题。
- **探索预算**：偶尔试用缺少数据的节点，使新节点与恢复的节点有机会被比较。
- **`smart-loadbalance`**：按地区自动分组，每条连接先选地区，再在该地区的好节点之间按质量与负载分摊，可作为嵌套代理的前置；`smart-region` 为单个地区生成出站。
- **LightGBM**：可选启用 LightGBM 模型参与评分，并可采集训练数据。

```json
{
  "outbounds": [
    { "type": "smart", "tag": "auto", "providers": ["my-subscription"] }
  ],
  "experimental": {
    "cache_file": { "enabled": true }
  }
}
```

常用字段：`url`、`interval`、`idle_timeout`、`timeout`、`expected_status`、`tolerance`、`policy_priority`、`prefer_asn`、`max_failed_times`、`use_lightgbm`、`collect_data`、`sample_rate`；全局设置位于 `experimental.smart`（`path`、`lightgbm`、`collector`）与 `experimental.geox`。旧版 Smart 的 `algorithm`、`hysteresis` 等字段已移除。

完整说明参见文档站的 [Smart 章节](https://michongs.github.io/sing-box/zh-Hans/docs/smart/)：[快速上手](https://michongs.github.io/sing-box/zh-Hans/docs/smart/quick-start/)、[工作原理](https://michongs.github.io/sing-box/zh-Hans/docs/smart/how-it-works/)、[配置](https://michongs.github.io/sing-box/zh-Hans/docs/smart/config/)、[Smart 负载均衡](https://michongs.github.io/sing-box/zh-Hans/docs/smart/smart-loadbalance/)。

## XHTTP 传输

`xhttp` 传输实现 XTLS/Xray-core 的 XHTTP（SplitHTTP）协议，行为与 Xray-core v26.9.30 对齐，同时提供入站（服务端）与出站（客户端）实现，可用于所有支持 V2Ray 传输层的协议。订阅解析同样支持 XHTTP，包括 Clash 配置中的 `xhttp-opts`，以及 VLESS、VMess、Trojan 分享链接中的 `type=xhttp`（含 `splithttp`）。

### 传输模式

| 模式 | 请求形态 |
|---|---|
| `stream-one` | 单个 POST 请求，请求体承载上行，响应体承载下行，适用于 HTTP/2 与 HTTP/3 |
| `stream-up` | GET 请求承载下行，POST 长请求体承载上行 |
| `packet-up` | GET 请求承载下行，上行数据分批以独立请求发送，由服务端按序号重排；兼容性最好 |
| `auto` | 客户端：使用 REALITY 时为 `stream-one`（配置 `download_settings` 时为 `stream-up`），其余情况为 `packet-up`。服务端：接受全部模式 |

客户端按以下规则选择 HTTP 版本：使用 REALITY 时为 HTTP/2；未启用 TLS 或 ALPN 仅为 `http/1.1` 时为 HTTP/1.1；ALPN 仅为 `h3` 时为 HTTP/3；其余情况为 HTTP/2。服务端在 ALPN 仅为 `h3` 时监听 UDP 并提供 HTTP/3 服务（需要 `with_quic`）。HTTP/3 由 QUIC 完成 TLS 握手，uTLS 指纹无法应用；与 Xray 一致，此时忽略 `utls` 设置（如分享链接中的 `fp=chrome`），改用标准库 TLS，证书校验、SNI、ALPN 与 ECH 设置保持不变。

### 功能

- **请求特征混淆**：启用 `x_padding_obfs_mode` 后，可自定义填充数据的字段名、位置（`queryInHeader`、`header`、`cookie`、`query`）及生成方式（`repeat-x`、`tokenish`），以规避基于固定 `x_padding` 特征的 CDN 规则。
- **元数据位置**：`session_placement` 与 `seq_placement` 可将会话标识与序号从路径移至请求头、Cookie 或查询参数；`session_id_table` 与 `session_id_length` 用于自定义会话标识的字符集与长度。
- **上行方法与数据位置**：`uplink_http_method` 可改用 `PUT`、`PATCH` 或 `GET`；在 `packet-up` 模式下，`uplink_data_placement` 可将上行数据分片置于请求头或 Cookie 中，适用于仅允许 GET 请求的 CDN。
- **浏览器特征**：`user_agent` 取值为 `chrome`、`firefox`、`safari`、`edge`、`curl` 或 `golang` 时，按对应客户端生成请求头（含 Sec-CH-UA 客户端提示）；其他取值作为 User-Agent 原样发送。
- **连接复用（XMUX）**：`xmux` 控制连接池的并发数、连接数及轮换策略，默认值与 Xray 一致。
- **上下行分离**：`download_settings` 为下行请求指定独立的服务器、TLS、拨号及 XHTTP 参数。
- **HTTP/3 拥塞控制**：`quic_congestion` 支持 `bbr`（默认）、`reno` 与 `force-brutal`。
- **HTTP/1.1 上行连接池**：HTTP/1.1 下 `packet-up` 模式的上行请求预先完整序列化，并通过连接池复用连接；写入或读取响应失败时自动重试。

### 配置示例

XHTTP 字段直接写在 `transport` 对象中，与 `type` 同级。

服务端（入站）：

```json
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": "::",
      "listen_port": 443,
      "users": [{ "name": "user1", "uuid": "00000000-0000-0000-0000-000000000000" }],
      "tls": {
        "enabled": true,
        "server_name": "example.com",
        "alpn": ["h2", "http/1.1"],
        "certificate_path": "cert.pem",
        "key_path": "key.pem"
      },
      "transport": {
        "type": "xhttp",
        "path": "/your-path",
        "host": "example.com",
        "mode": "auto"
      }
    }
  ]
}
```

客户端（出站）：

```json
{
  "outbounds": [
    {
      "type": "vless",
      "tag": "proxy",
      "server": "example.com",
      "server_port": 443,
      "uuid": "00000000-0000-0000-0000-000000000000",
      "tls": { "enabled": true, "server_name": "example.com" },
      "transport": {
        "type": "xhttp",
        "path": "/your-path",
        "host": "example.com",
        "mode": "auto"
      }
    }
  ]
}
```

客户端使用 HTTP/3 与 BBR 拥塞控制：

```json
{
  "type": "vless",
  "tag": "proxy-h3",
  "server": "example.com",
  "server_port": 443,
  "uuid": "00000000-0000-0000-0000-000000000000",
  "tls": { "enabled": true, "server_name": "example.com", "alpn": ["h3"] },
  "transport": {
    "type": "xhttp",
    "path": "/your-path",
    "host": "example.com",
    "quic_congestion": "bbr"
  }
}
```

客户端启用请求特征混淆：

```json
{
  "type": "vless",
  "tag": "proxy-obfs",
  "server": "cdn.example.com",
  "server_port": 443,
  "uuid": "00000000-0000-0000-0000-000000000000",
  "tls": { "enabled": true, "server_name": "cdn.example.com" },
  "transport": {
    "type": "xhttp",
    "path": "/api",
    "host": "cdn.example.com",
    "mode": "packet-up",
    "x_padding_obfs_mode": true,
    "x_padding_method": "tokenish",
    "x_padding_placement": "queryInHeader",
    "x_padding_key": "_dc",
    "x_padding_header": "X-Cache",
    "uplink_http_method": "PUT",
    "session_placement": "header",
    "session_key": "X-Auth-Token",
    "seq_placement": "cookie",
    "seq_key": "chunk",
    "user_agent": "chrome"
  }
}
```

客户端通过仅允许 GET 请求的 CDN 传输（上行数据置于请求头）：

```json
{
  "type": "vless",
  "tag": "proxy-get-only",
  "server": "cdn.example.com",
  "server_port": 443,
  "uuid": "00000000-0000-0000-0000-000000000000",
  "tls": { "enabled": true, "server_name": "cdn.example.com" },
  "transport": {
    "type": "xhttp",
    "path": "/api",
    "host": "cdn.example.com",
    "mode": "packet-up",
    "uplink_http_method": "GET",
    "uplink_data_placement": "header",
    "uplink_data_key": "X-Payload",
    "uplink_chunk_size": "3000-4000",
    "session_placement": "header",
    "seq_placement": "query",
    "seq_key": "page"
  }
}
```

客户端上下行分离（上行与下行经由不同入口到达同一服务端）：

```json
{
  "type": "vless",
  "tag": "proxy-split",
  "server": "up.example.com",
  "server_port": 443,
  "uuid": "00000000-0000-0000-0000-000000000000",
  "tls": { "enabled": true, "server_name": "up.example.com" },
  "transport": {
    "type": "xhttp",
    "path": "/your-path",
    "host": "up.example.com",
    "mode": "stream-up",
    "download_settings": {
      "server": "down.example.com",
      "server_port": 443,
      "tls": { "enabled": true, "server_name": "down.example.com" },
      "path": "/your-path",
      "host": "down.example.com"
    }
  }
}
```

### 字段参考

全部字段（含默认值、取值范围与适用端）参见 [V2Ray 传输层 · XHTTP](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/shared/v2ray-transport/#xhttp)。

## VLESS Encryption

VLESS 入站的 `decryption` 与出站的 `encryption` 字段实现 Xray-core 的 VLESS Encryption（`mlkem768x25519plus`），与 Xray-core 互通。该加密层位于传输层与 VLESS 头部之间：通过 ML-KEM-768 与 X25519 混合密钥交换建立具备前向安全的会话，以 X25519 或 ML-KEM-768（抗量子）密钥认证服务端，支持 0-RTT 会话复用及重放检测。

启用加密后，`xtls-rprx-vision` 流控以加密层代替外层 TLS 工作，因此可用于 XHTTP、WebSocket、gRPC 等任意传输层，也可在不启用 TLS 的情况下使用；内层 TLS 1.3 流量切换为直接转发时绕过加密层，与 Xray-core 行为一致。未启用加密时，Vision 仍仅支持直接基于 TLS 或 REALITY 的连接。

订阅解析支持分享链接中的 `encryption` 参数与 Clash 配置中的 `encryption` 字段。

取值格式与 Xray-core 相同：

| 字段 | 格式 |
|---|---|
| 入站 `decryption` | `mlkem768x25519plus.<外观>.<票据有效期>.[填充.]<服务端密钥>` |
| 出站 `encryption` | `mlkem768x25519plus.<外观>.<0rtt 或 1rtt>.[填充.]<客户端密钥>` |

- **外观**：`native` 为 TLS 记录形态；`xorpub` 额外混淆公钥；`random` 使全部流量呈现为随机字节。双方取值必须一致。
- **票据有效期**：服务端签发的 0-RTT 票据有效期，如 `600s` 或范围 `300-600s`；`0s` 表示禁用 0-RTT。
- **填充**：可选，如 `100-111-1111.75-0-111.50-0-3333`，依次为长度与间隔参数，未设置时采用 Xray 默认值。
- **密钥**：执行 `sing-box generate vless-encryption` 生成成对的 `decryption` 与 `encryption`；X25519 与 ML-KEM-768 认证任选其一。

```json
{
  "type": "vless",
  "server": "example.com",
  "server_port": 443,
  "uuid": "bf000d23-0752-40b4-affe-68f7707a9661",
  "flow": "xtls-rprx-vision",
  "encryption": "mlkem768x25519plus.native.0rtt.<client key>",
  "tls": {
    "enabled": true,
    "server_name": "example.com"
  },
  "transport": {
    "type": "xhttp",
    "path": "/xhttp"
  }
}
```

## QUICX 协议

`quicx` 入站与出站实现 QUICX 代理协议。传输层与标准 HTTP/3 服务器不可分辨（ALPN `h3`）：TCP 经 QUIC 双向流转发，UDP 经 QUIC DATAGRAM 转发并在超出路径上限时分片，所有分片均携带目标地址。

- **0-RTT**：客户端复用上一次连接的会话票据，认证、CONNECT 请求与首段数据随第一个航班发出；0-RTT 被拒绝时在握手完成后重发，不会中断连接。
- **抗重放**：每个连接的认证请求携带随机 nonce，服务端拒绝其他会话重复使用同一 nonce（最近 65536 个会话、最长 24 小时），重放的 0-RTT 航班无法建立代理连接。
- **鉴权失败策略**：`auth_failure_policy` 为 `h3_close` 时以 `H3_NO_ERROR` 正常关闭，为 `silent_drop` 时静默丢弃并在 30 秒宽限期后本地回收；非 QUICX 的 HTTP/3 请求按同一策略处理。
- **拥塞控制与诊断**：`bbr_profile` 选择 BBR 配置（默认 `conservative`）；`qlog_directory` 为每个连接写入 qlog 日志，`qlog_max_size` 限制目录总大小（默认 300 MB）。
- 支持多用户（入站 `users`，可用于 `auth_user` 路由规则）、`udp_gso`、订阅 Provider 的拨号与 TLS 覆写；出站启用 uTLS 时 QUIC 握手忽略指纹。
- **QUIC 传输层**：`quic-go` 与 `sing-quic` 依赖替换为 QUICX 作者基于 reF1nd 同一基线维护的分支（[BanYeHanFeng/quic-go](https://github.com/BanYeHanFeng/quic-go)、[BanYeHanFeng/sing-quic](https://github.com/BanYeHanFeng/sing-quic)）。丢包检测的 packet threshold 按链路实际乱序程度自适应（上限 64，无新证据时逐步回落），time threshold 计入对端 `max_ack_delay`；UDP 分片按连接当前的 DATAGRAM 载荷上限起步；qlog 额外记录全部丢包、伪丢包归因与 BBR 状态。这些改动作用于所有基于 QUIC 的协议。

```json
{
  "type": "quicx",
  "tag": "quicx-out",
  "server": "example.com",
  "server_port": 443,
  "password": "hello",
  "tls": {
    "enabled": true,
    "server_name": "example.com"
  }
}
```

完整字段说明参见 [QUICX 入站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/inbound/quicx/)与 [QUICX 出站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/quicx/)。

## Nowhere 协议

`nowhere` 入站（Portal）与出站实现 Nowhere 2.1（ALPN `nw2`）。认证使用绑定 TLS exporter 的 AuthFrame，强制 TLS 1.3。

- **载体矩阵**：出站的 `up` 与 `down` 分别选择上行与下行载体（`tcp` 为 TLS/TCP，`udp` 为 QUIC），可组合为对称或非对称矩阵；`mix` 按 flow 在 `tcp/tcp` 与 `udp/udp` 等组合间选择，主路由准备超时后切换。
- **TLS 连接复用**：`mux=1` 启用基于信用窗口的 TLS Mux 分片；`mux=0` 时可通过 `pool` 维持预热连接池，`prewarm_on_start` 在启动后立即填充。
- **Morph**：`morph` 为全部载体启用密钥变换，TLS 之下附加 64 字节随机前导，TLS 与 QUIC 之下使用由共享密钥派生的方向性 ChaCha20 密钥。两端必须同时启用。
- **Portal 链式转发**：入站 `next` 将全部 flow 转发至下一个 Portal，最多 7 跳；`pin` 与 `next.pin` 支持叶子证书 SHA-256 固定。
- 入站支持未认证连接数限制（全局与按来源），并可作为 TCP 注入目标；QUIC 拥塞控制器通过 `quic_congestion_control` 选择。

```json
{
  "type": "nowhere",
  "tag": "nowhere-out",
  "server": "example.com",
  "server_port": 2077,
  "password": "secret",
  "up": "udp",
  "down": "tcp",
  "morph": true,
  "tls": {
    "enabled": true,
    "server_name": "example.com"
  }
}
```

完整字段说明参见 [Nowhere 入站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/inbound/nowhere/)与 [Nowhere 出站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/nowhere/)。

## AnyX 协议与 PseudoVPN

`anyx` 入站与出站实现 AnyX 协议。AnyX 由 AnyTLS 改造而来，仍是多路复用协议，但不再强制依赖 TLS，与 AnyTLS 不互通。

- **承载方式**：可直接跑在明文 TCP 上，也可叠加 TLS（支持 REALITY 与幻影 TLS）或 V2Ray 传输层（ws / xhttp / grpc / http / quic）。
- **会话加密**：`encryption` 可在会话内再套一层 Shadowsocks AEAD 或 2022 加密，两端配置须一致。
- **填充**：`padding_scheme` 为 `auto` 时按 `padding_scheme_interval` 定期生成新方案，由服务端下发给客户端。认证前的填充量受 `padding_limit` 限制，用于防御慢速耗尽。
- **回落**：首包认证失败的连接转交给 `fallback`；启用 TLS 时，也可以用 `fallback_for_alpn` 按协商出的 ALPN 选择回落目标。
- **连接池**：出站可设置最小空闲会话数和空闲超时，也可以用 `disable_reuse` 完全关闭复用；`network` 声明是否支持 UDP。

### PseudoVPN

两端都开启 `pseudo_vpn` 后，AnyX 会话可以直接透传三层 IP 报文，工作方式类似 VPN。

- **服务端**：创建一块 TUN 网卡，从 `address` 指定的虚拟子网（最多一个 IPv4 和一个 IPv6 前缀）中为每个客户端租出地址，再把报文交给主机转发。
  - 地址是粘性的：客户端在租约有效期内重连拿回原地址；客户端重启后，服务端按认证用户把先前的地址还给它。
  - 防护措施：单个地址池最多 65536 条租约，只转发源地址属于该客户端租约的报文（严格 RPF），租约失效通知会限速发送。
  - 主机的转发与 NAT 规则需要自行配置，文档给出了 iptables 和 nftables 示例。
- **客户端**：开启 `pseudo_vpn` 的出站成为[预匹配](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/shared/pre-match/) `route` 的三层目标。TUN 入站在三层转四层之前路由给它的 TCP 与 ICMP 连接，会以 IP 报文形式经 AnyX 会话转发。
  - 地址转换：出站在本地端口地址与租到的虚拟地址之间做 1:1 NAT，并修正 TCP、UDP、ICMP 校验和以及 ICMP 差错报文的内嵌头。
  - MSS 钳制：TCP MSS 按隧道 MTU 钳制。
  - UDP：PseudoVPN 不承载 UDP，按 `udp` 选择丢弃、回复 ICMP 端口不可达，或交还常规四层路径。
  - 会话与租约：会话断开后按需重建，失败时指数退避，不阻塞 TUN；重连和网络切换后保留原租约。

```json
{
  "outbounds": [
    {
      "type": "anyx",
      "tag": "anyx-vpn",
      "server": "example.com",
      "server_port": 443,
      "password": "...",
      "tls": { "enabled": true, "server_name": "example.com" },
      "pseudo_vpn": { "enabled": true, "udp": "transparent" }
    }
  ],
  "route": {
    "rules": [
      { "ip_cidr": ["10.0.0.0/8"], "action": "route", "outbound": "anyx-vpn" }
    ]
  }
}
```

订阅中的 `anytls` 节点可以通过 `override_anytls.use_anyx` 转换为 AnyX 节点，并通过 `override_anytls.pseudo_vpn` 统一开启 PseudoVPN，参见 [override_anytls](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/provider/override_anytls/)。

完整字段说明参见 [AnyX 入站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/inbound/anyx/)与 [AnyX 出站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/anyx/)。

## mieru 协议

`mieru` 入站与出站实现 [mieru](https://github.com/enfein/mieru) 代理协议（enfein/mieru v3），与 mihomo、mbox 的 mieru 节点互通，参照 [enfein/mbox](https://github.com/enfein/mbox) 接入并做了以下改进：

- **传输**：`transport` 为 `TCP`（默认）或 `UDP`，支持 `server_ports` / `listen_ports` 端口范围、`multiplexing` 多路复用级别、`handshake_mode`（如 `HANDSHAKE_NO_WAIT` 省去一个往返）、`traffic_pattern` 流量模式与 UDP 传输的 `mtu`。
- **拨号与监听**：客户端连接服务器经由 sing-box 拨号器，`detour`、`domain_resolver`、`bind_interface` 等拨号字段均生效，可作为 nested 组的入口或出口；UDP 传输经 sing-box DNS 解析服务器域名。服务端监听经由 sing-box 监听器，`netns`、`bind_interface`、`routing_mark`、`tcp_fast_open` 等监听字段均生效。
- **UDP**：UDP 以 UDP associate 承载在 mieru 会话中，数据包头直接写在缓冲区头部空间，不额外分配内存。
- **生命周期**：客户端在启动阶段才启动（`sing-box check` 不会建立会话），网络变化时重建以丢弃失效的底层连接；mieru 的日志转入 sing-box 日志。
- **订阅**：Clash 订阅的 `type: mieru` 节点与 `mierus://` 分享链接会转换为 mieru 出站。

```json
{
  "type": "mieru",
  "tag": "mieru-out",
  "server": "example.com",
  "server_port": 2999,
  "transport": "TCP",
  "username": "alice",
  "password": "secret",
  "multiplexing": "MULTIPLEXING_LOW"
}
```

完整字段说明参见 [mieru 入站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/inbound/mieru/)与 [mieru 出站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/mieru/)。

## nested 嵌套代理组

`nested` 组实现两跳链式代理：每个连接先经过 `detour`（入口），再到所选的出口。它是成员经入口拨号的选择器，成员可以来自静态出站与订阅 Provider。

- **按需构建**：组为每个出口注册成员出站 `<出口>@<组>`，真正拨号的出口副本（`detour` 指向入口）在第一次连接或测延迟时才创建；出口不变或配置相同的成员在订阅更新时复用，有几百个节点的订阅只为实际用到的节点付出开销。
- **代理组出口**：出口可以是 selector、urltest、loadbalance 等代理组，每个连接链接该组此刻使用的节点（loadbalance 逐连接选择）。
- **防泄露**：组或入口没有可用成员（退化为 `Compatible`）时阻断全部连接；拿不到配置的出口（端点、其他 nested 组的成员）拒绝连接而不是直连。
- **Clash API**：组以 `Selector` 类型上报，metacubexd、zashboard 等面板可直接切换，并附带 `nested`、`detour`、`detourNow` 字段；成员的延迟记录是整条链的延迟，成员不出现在 `GLOBAL` 列表中。

```json
{
  "type": "nested",
  "tag": "chain",
  "detour": "entry",
  "outbounds": ["exit-a", "exit-b"],
  "providers": ["landing"]
}
```

完整说明参见 [Nested](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/nested/)。

## EasyTier 端点

`easytier` 端点将 sing-box 接入 [EasyTier](https://github.com/EasyTier/EasyTier) 虚拟网络。EasyTier 内核以 WebAssembly 形式内嵌并由 wazero 执行，无需另行部署 `easytier-core`。该功能为实验性功能，需使用 `with_easytier` 构建标记，二进制文件体积约增加 11 MB。

- **组网**：支持配置对等节点（`peers`）、监听地址（`listeners`）、虚拟地址（`address`，省略时通过 DHCP 分配）、加密算法、安全模式（基于 X25519 的节点认证）以及打洞与中继相关选项。
- **子网代理与出口节点**：`proxy_networks` 向虚拟网络发布本地子网，并可通过 `mapped_cidr` 映射为其他网段；`enable_exit_node` 允许本节点作为出口；`exit_nodes` 指定所使用的出口节点。来自对等节点的流量作为该端点的入站流量进入 sing-box 路由，源地址为对端的虚拟 IP。
- **端口转发**：`port_forwards` 将本地端口转发至虚拟网络中的地址。
- **Web 配置**：`web` 连接 EasyTier Web 配置服务器（easytier-web），运行服务器下发的网络，并随服务器配置变更自动增删。
- **Magic DNS**：`easytier` 类型的 DNS 服务器以 `<hostname>.<zone>` 形式解析虚拟网络中各节点的地址，默认区域为 `et.net`。
- **协议**：支持 TCP、UDP 与 ICMP。

wazero 仅在 amd64 与 arm64 架构上以编译方式执行，其他架构使用解释器执行。因此，发布构建仅提供 Windows、Linux、macOS 的 amd64 与 arm64 版本，以及 Android 的 arm64 版本。

```json
{
  "dns": {
    "servers": [
      { "type": "local", "tag": "local" },
      { "type": "easytier", "tag": "easytier-dns", "endpoint": "easytier-ep" }
    ],
    "rules": [
      { "preferred_by": "easytier-dns", "action": "route", "server": "easytier-dns" }
    ]
  },
  "endpoints": [
    {
      "type": "easytier",
      "tag": "easytier-ep",
      "network_name": "my-network",
      "network_secret": "my-secret",
      "hostname": "laptop",
      "address": "10.144.144.2/24",
      "peers": ["tcp://public.easytier.cn:11010"]
    }
  ],
  "route": {
    "rules": [
      { "preferred_by": "easytier-ep", "outbound": "easytier-ep" }
    ],
    "default_domain_resolver": "local"
  }
}
```

完整字段说明参见 [EasyTier 端点](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/endpoint/easytier/)与 [EasyTier DNS 服务器](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/dns/server/easytier/)。

## eBPF 入站

`ebpf` 入站无需创建 TUN 设备，即可将本机或下游设备的 TCP / UDP 流量透明导入 sing-box 路由。该入站源自 reF1nd，本分支改用 [MiChongs/sing-ebpf](https://github.com/MiChongs/sing-ebpf)（当前版本 v0.1.0-alpha.17）并同步维护集成代码。运行时为纯 Go 实现，使用 `with_ebpf` 构建时不需要 cgo 或 Android NDK。

| 拦截范围 | 数据面 | 工作方式 |
|---|---|---|
| `local`（本机） | `cgroup`（默认） | 通过 cgroup v2 钩子改写本机连接的目标地址，不挂载网卡 |
| `local`（本机） | `tc` | 在默认网卡出口挂载 TC 程序，经由 veth 投递 |
| `shared`（下游设备） | `packet_rewrite`（默认） | 在下游网卡入口改写请求、出口还原响应，仅支持以太网 |
| `shared`（下游设备） | `socket_assign` | 将数据包分配至透明监听套接字，支持原始 IP、PPP、SLIP 及 IPIP / SIT / GRE 链路 |

- sing-box 自身的套接字通过 socket cookie 排除在本机拦截之外。
- 在 Android 15 及以上版本中，入站运行期间替换 netd 在 cgroup v2 根节点挂载的占位程序，停止时恢复原状。
- 支持按 UID、Android 用户、应用包名、源地址、MAC 地址、目标端口及规则集过滤流量。
- `sing-box tools ebpf status` 可在不挂载任何程序的情况下检查内核支持情况。

运行要求：Linux 或 Android 系统，内核启用 BPF 相关选项，`cgroup` 数据面需挂载 cgroup v2。建议以 root 权限运行，或至少具备 `CAP_NET_ADMIN` 与 `CAP_BPF` 权限。

```json
{
  "inbounds": [
    {
      "type": "ebpf",
      "tag": "ebpf-in",
      "local": {
        "enabled": true,
        "data_plane": "cgroup",
        "bypass_private_address": true
      }
    }
  ]
}
```

完整说明参见 [eBPF 入站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/inbound/ebpf/)、[内核要求](https://michongs.github.io/sing-box/zh-Hans/docs/manual/misc/ebpf-kernel-requirements/)与[故障排查](https://michongs.github.io/sing-box/zh-Hans/docs/manual/misc/ebpf-troubleshooting/)。

## 域名解析与分流

从上游 `v1.15.0-beta.4` 开始，`resolve` 支持 `route_only`。**请将旧配置中的 `"match_only": true` 改为 `"route_only": true`**。本分支已移除旧字段，保留旧字段会导致配置检查失败。

```json
{ "action": "resolve", "server": "route-dns", "route_only": true }
```

- **分流与建连分开。** 直连、WireGuard、Tailscale、NetBird、MASQUE、OpenVPN、OpenConnect、IKEv2、SSTP、SOCKS4 和 Tailcat 按自身解析策略处理域名，支持域名的代理仍可传递域名。仅当 VLESS 或 VMess 的 UDP 实际使用 `packetaddr` 且需要 IP 时，才复用分流结果。
- **多次解析各有用途。** 后续规则只匹配最新解析结果。若此前已有普通 `resolve`，建连时会恢复最后一次普通解析的地址。
- **地址与版本同步。** `ip_version` 将 IPv4 映射的 IPv6 地址按 IPv4 处理。嗅探覆写目标或使用 `override_address` 会清除旧结果，内部 DNS 查询也会隔离解析状态。

参见 [resolve 配置与多次解析示例](docs-site/content/translations/configuration/route/rule_action.zh-Hans.mdx#route_only)。

## TCP 并发拨号

`dns.tcp_concurrent` 对域名解析出的多个地址并发建立 TCP 连接，采用最先建立的连接，对应 mihomo 的 `tcp-concurrent`。

```json
{
  "dns": {
    "tcp_concurrent": true
  }
}
```

**适用范围**：凡是拨号返回前已确认与目标握手的路径都会并发：`direct` 出站（域名与 `resolve` 路由动作解析出的地址）、所有出站的服务器地址、WireGuard / Tailscale / OpenVPN / OpenConnect / MASQUE / EasyTier 端点与 `tailcat` 出站在隧道内的连接，以及经由 `detour` 交给这些出站的连接（由 detour 目标接收全部地址后自行并发）。`socks` 与 `http` 出站经代理服务器并发路由已解析的目标，需在该出站上显式设置 `tcp_concurrent: true`，因为这取决于服务器是否在到达目标后才答复（sing-box 的 SOCKS 入站与 Squid 如此，sing-box 的 HTTP 入站与 mihomo 会立即答复）。

**不适用**：UDP（建立连接不发送数据，无从竞速）、`tcp_fast_open`（握手推迟到首次写入）、VMess / VLESS / Trojan / Shadowsocks 等在服务器到达目标之前即返回的代理协议。

与 mihomo 同时向全部地址发起连接相比：

- **按历史与地址族排序**：最近一次连上该目标的地址最先尝试，一分钟内失败过的地址最后尝试，其余地址从优先地址族开始 IPv6 与 IPv4 交替排列（RFC 8305）。失败记录按地址与端口保存，共用同一地址的域名可相互受益；网络变化时清空。
- **自适应启动**：没有近期记录的目标同时尝试全部地址；10 分钟内连接过的目标先只尝试上次胜出的地址，若它在其平滑连接耗时的两倍（20–250 ms）内未连上，再开始其余尝试。连接正常的目标只需一次握手。
- **失败立即补位**：任一尝试失败时立即开始下一个尝试，不等待间隔。
- **取消落败尝试**：连接建立后立即取消其余尝试，此后才完成的连接立即关闭。
- **可调节**：`attempt_delay` 设定固定间隔（`0s` 即全部同时开始），`max_concurrent` 限制同时进行的尝试数量；拨号字段 `tcp_concurrent` 可为单个出站强制开启或关闭。
- **运行时开关与观测**：`GET` / `PATCH /configs` 的 `tcp-concurrent` 与 mihomo 面板兼容；`GET /dns/tcp-concurrent` 查看统计与连接历史，`DELETE /dns/tcp-concurrent` 清空历史；可观测性导出 `singbox_tcp_concurrent_*` 指标，Grafana 面板含对应图表。

字段说明参见 [DNS](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/dns/#tcp_concurrent) 与 [拨号字段](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/shared/dial/#tcp_concurrent)。

## 订阅 Provider 扩展

### 订阅自带 DNS（`provider_domain_resolver`）

在 `override_dialer` 中开启 `provider_domain_resolver` 后，节点的服务器地址改用订阅自带的 DNS 服务器解析：

```json
{
  "type": "remote",
  "tag": "airport",
  "url": "https://example.com/sub",
  "override_dialer": {
    "provider_domain_resolver": {
      "resolver": "local-dns",
      "outbound_strategy": "prefer_ipv4"
    }
  }
}
```

- **来源**：
  - Clash 订阅：取 `dns.proxy-server-nameserver`，为空时取 `dns.nameserver`。支持 mihomo 的纯 IP、`udp://`、`tcp://`、`tls://`、`quic://`、`https://`、`h3://` 写法，以及 `#h3=true`、`#skip-cert-verify=true` 参数。
  - sing-box 订阅：取 `route.default_domain_resolver` 指向的服务器，不存在时依次取 `dns.final` 和第一个服务器；指向 `group` 时展开为其成员。
  - 只保留 udp / tcp / tls / quic / https / h3 服务器，重复项会合并。DNS 段有问题不影响节点导入。
- **注册方式**：每个订阅注册一个固定的 `<订阅 tag>-dns` 服务器（类型 `provider`）。订阅更新时只热替换其中的成员，节点不会重建；DNS 列表没有变化时，已有连接保持不变。远程订阅的 DNS 服务器会和节点一起写入缓存。
- **查询方式**：多个成员并发查询，采用最快的 NOERROR / NXDOMAIN 应答。
  - 超时：订阅 DNS 最多使用一次查询一半的超时时间，剩余时间留给 `resolver` 回落；全部成员都无响应时，之后 30 秒内的查询直接走回落。
  - 环路：多个订阅互相回落时直接报错，不会形成循环。
  - 缓存：成员变化后，DNS 缓存随之失效。
- **拨号**：订阅 DNS 不经过 `detour`，以免通过节点解析节点地址形成环路；`override_dialer` 的其余拨号字段（`bind_interface`、`routing_mark` 等）对它照常生效。订阅为 DNS 服务器指定的拨号字段和 TLS 文件路径会被忽略。
- **复用连接**：只要还有被引用的节点，订阅 DNS 就会保持空闲连接，DoH 等协议不用每次查询都重新握手。

### Clash 订阅中的 VPN 端点

- **OpenVPN** 使用 TLS 模式。订阅中的 `data-ciphers` 和 `data-ciphers-fallback` 分别优先决定协商列表和回退算法。只写了 `cipher` 时，Provider 会用它填充两项。原生 `openvpn-client` 的 `cipher` 仍仅适用于 `static_key` 模式。
- **Cloudflare WARP MASQUE** 支持 `network: h3`（默认，需要 `with_quic`）和 `network: h2`。请提供已注册的 `private-key`、服务端 `public-key` 及至少一个隧道地址（`ip` 或 `ipv6`）。Provider 使用客户端密钥签发短期证书，始终校验服务端公钥。可用 `sni`、`uri`、`mtu` 和 `handshake-timeout` 覆写默认值。
- **隧道内 DNS**。当 Clash 的 OpenVPN 或 WARP MASQUE 节点设置了 `remote-dns-resolve: true` 和由 IP 地址组成的 `dns` 列表时，Provider 将其转换为 `inner_dns_servers`。查询通过相应的 VPN 隧道发出，VPN 服务器自身仍使用拨号设置解析。未配置远程 DNS 时沿用现有 DNS 路由。WARP 的 `h3-l4proxy` 仍不支持。

升级到 beta.7 修订版 .3 后，Provider 会在读取旧缓存时迁移 OpenVPN TLS 节点的 `cipher`，保留静态密钥节点的原始配置。检测到旧版缓存标识时，远程 Provider 会保留可用节点并在后台重新下载一次订阅，补回旧版本跳过的节点。只有本地文件、没有缓存记录时，请手动刷新订阅。

### 覆写范围

`override_dialer` 现在作用于订阅中所有会发起拨号的协议，包括 ssh、naive、mieru、EasyTier、OpenVPN 等此前会静默忽略覆写的协议，`direct` 除外。`override_anytls` 同时作用于 `anytls` 与 `anyx` 节点，并新增 `use_anyx`、`pseudo_vpn` 及 AnyX 会话相关字段。

字段说明参见 [override_dialer](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/provider/override_dialer/)与 [override_anytls](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/provider/override_anytls/)。

## Clash API 扩展

### 规则命中统计

与 mihomo 一致，`GET /rules` 返回的每条规则均包含 `extra` 字段：

| 字段 | 说明 |
|---|---|
| `disabled` | 规则是否已禁用 |
| `hitCount` / `hitAt` | 命中次数与最近命中时间 |
| `missCount` / `missAt` | 未命中次数与最近未命中时间 |

规则列表依次包含路由规则与 DNS 规则，`index` 为规则在合并列表中的位置。`PATCH /rules/disable` 按索引批量启用或禁用规则，请求体为索引到布尔值的映射，例如 `{"0": true, "5": false}`，成功时返回 204。

统计仅计入顶层规则，已禁用的规则及位于首条终止规则之后的规则不参与计数。统计数据保存在内存中，重启或重新加载配置后清零。

### nested 组

`nested` 组以 `Selector` 类型上报，面板可直接切换；附带 `nested: true`、`detour`（入口）与 `detourNow`（入口当前节点）。成员 `<出口>@<组>` 附带 `nestedGroup` 与 `exit`，不出现在 `GLOBAL` 列表中。`PUT /proxies/{组}` 接受出口标签或成员标签。

### Smart 管理接口

| 接口 | 说明 |
|---|---|
| `DELETE /proxies/{name}` | 清除手动指定的节点 |
| `PATCH /proxies/{name}` | 与 `PUT /proxies/{name}` 相同 |
| `GET` / `DELETE /proxies/{name}/weights` | 查询或清除 Smart 组的节点权重 |
| `GET /smart/weights` | 查询全部 Smart 组的节点权重 |
| `GET /smart/groups` | 列出 Smart 组 |
| `GET /smart/groups/{name}/diag` | 获取 Smart 组诊断信息 |
| `POST /smart/groups/{name}/block/{node}` | 屏蔽指定节点 |
| `DELETE /smart/groups/{name}/block/{node}` | 解除屏蔽 |
| `GET` / `PUT /smart/groups/{name}/regions`、`DELETE …/regions/lock`、`POST …/regions/detect` | 查询或调整 smart-loadbalance 的地区、解除地区锁定、重新识别地区 |
| `PUT /smart/groups/{name}/balance` | 调整 smart-loadbalance 的分配策略 |
| `POST /smart/groups/{name}/recompute` | 重新计算节点评分 |
| `POST /smart/groups/{name}/clear-selection` | 清除已记录的节点选择 |
| `POST` / `DELETE /cache/smart/flush[/{name}]` | 清除全部或指定 Smart 组的缓存 |
| `DELETE /connections/smart/{id}` | 关闭连接并屏蔽其所用节点 |

接口说明参见 [Clash API](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/experimental/clash-api/)。

## 其他改进

- **URLTest 健康检查**：自动选择时，连接失败 3 秒后单独复测该节点。复测通过则保留延迟并信任 1 分钟，否则移除历史结果并重新选点。手动固定的成员由用户解除固定或触发组测速后恢复自动选择。详见 [URLTest](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/urltest/)。
- **缓存一致性**：规则集与订阅 Provider 的缓存记录与磁盘文件不一致时，直接加载磁盘文件，不再重新下载。远程规则集的下载体积上限为 50 MiB。
- **订阅解析**：支持 XHTTP 配置与 VLESS Encryption；正确解析 ECH 配置中的 `query-server-name`；修复 VMess `cipher: auto` 在 TLS 下被转换为 `zero` 的问题。
- **网络切换**：尚未获取默认网卡时由内核选择路由；网络切换期间的不可达错误降为 Debug 级别，且每秒至多记录一次。
- **日志**：没有日志订阅者时，不再格式化超出日志级别的条目。
- **配置语法预校验**：命令行程序在解析配置前进行轻量语法检查，可识别 `//`、`#` 与 `/* */` 注释。未闭合的字符串、未闭合的块注释以及多余的 `}` 或 `]` 将报告行号与列号，文件末尾未闭合的括号将报告缺失数量。此项检查用于避免上游 JSON 注释解析器在遇到格式错误的配置时持续占用内存直至进程被终止。

## 继承自 reF1nd 的功能

- **订阅 Provider**：支持本地与远程订阅，可解析 Clash、sing-box、SIP008 及分享链接格式。远程订阅启动时优先加载缓存，拉取失败不影响启动，并支持 ETag 条件请求。订阅节点的标签为 `<provider>/<tag>`，重复标签自动追加序号。参见 [Provider 文档](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/provider/)。
- **URLTest 故障转移**：`urltest` 出站组的 `fallback` 选项按配置顺序选择第一个可用且延迟不超过 `max_delay` 的节点；所有已测试节点的延迟均超过 `max_delay` 时，选择其中延迟最低的节点。手动指定的节点优先于故障转移逻辑。

  ```json
  {
    "type": "urltest",
    "tag": "fallback",
    "outbounds": ["A", "B", "C"],
    "fallback": {
      "enabled": true,
      "max_delay": "200ms"
    }
  }
  ```

- **`loadbalance` 出站组**：支持 `round-robin`（默认）、`consistent-hashing` 与 `sticky-sessions` 策略。参见 [loadbalance 文档](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/loadbalance/)。
- **`pass` 出站**：路由规则指向 `pass`（或当前选择为 `pass` 的 `selector`）时，跳过该规则并继续匹配后续规则。
- **入站 TLS**：`server_names` 支持配置多个服务器名称；启用 `reject_unknown_sni` 后，SNI 既不匹配 `server_name` / `server_names`，也不在证书覆盖范围内的连接将被拒绝。
- **TCP Keep-Alive**：入站与出站均可独立配置 `tcp_keep_alive`、`tcp_keep_alive_interval`、`tcp_keep_alive_count` 与 `disable_tcp_keep_alive`。
- **DNS 缓存**：新增 `round_robin_cache`、`min_cache_ttl` 与 `max_cache_ttl` 选项。
- **TUN**：新增 `auto_redirect_disable_mark_mode` 选项。
- **Clash API**：`/providers/proxies` 与 `/providers/rules` 提供完整实现；`PUT /rules/{uuid}` 用于启用或禁用单条规则。

## 发布产物

推送 `v*` 标签或手动触发 `xiaobaf14g-release.yml` 工作流后，将构建全部产物并发布至 [Releases](https://github.com/MiChongs/sing-box/releases)。版本号格式为 `<上游版本>-xiaobaf14g.<序号>`（例如 `1.15.0-beta.7-xiaobaf14g.1`），包含 `-alpha`、`-beta` 或 `-rc` 的版本标记为预发布版本。

默认发布构建已启用 `with_openvpn`，标准版和实验版均支持 OpenVPN 端点及 DNS 传输。

Windows 版的压缩包包含 `wintun.dll` 和 `licenses/wintun.txt`。使用 TUN 时请将对应架构的 DLL 与程序放在同一目录。

命令行程序的文件名格式为 `sing-box-<版本>-<系统>-<架构>[<后缀>].tar.gz`。

| 系统 | 架构 |
|---|---|
| Windows | `amd64`、`amd64-v3`、`amd64-v4`、`arm64`、`386` |
| Linux | `amd64`、`amd64-v3-glibc`、`arm64`、`arm64-musl`、`386`、`arm-v7`、`mipsle-softfloat`、`mips64le-softfloat`、`riscv64`、`loong64` |
| macOS | `amd64`、`arm64` |
| FreeBSD | `amd64`、`arm64` |
| Android | `arm64-v8a` |

| 后缀 | 说明 |
|---|---|
| `-v3` / `-v4` | 以 `GOAMD64=v3` / `GOAMD64=v4` 编译，分别要求 x86-64-v3（Haswell 及以上）与 x86-64-v4（支持 AVX-512）处理器 |
| `-v3-glibc` | 以 `GOAMD64=v3` 编译并启用 CGO，动态链接 glibc |
| `-musl` | 启用 CGO，基于 musl 完全静态链接 |
| `-ebpf` | 额外启用 `with_ebpf`，提供于全部 Linux 目标及 Android |
| `-easytier` | 额外启用 `with_easytier`，实验性构建，提供于 Windows、Linux、macOS 的 amd64 与 arm64 以及 Android |
| `-ebpf-easytier` | 同时启用 `with_ebpf` 与 `with_easytier`，实验性构建，提供于 Linux arm64 和 Android |
| `-naive` | 启用 `with_naive_outbound`，实验性构建，提供于 Windows 和 Linux 的 amd64、arm64 以及 Android arm64-v8a |

使用 NaiveProxy 出站请选择 `-naive` 包。Windows 和 Linux 请将包内的 `libcronet.dll` 或 `libcronet.so` 与程序放在同一目录，升级时一起替换。Linux 动态库需要 glibc。Android 版静态链接 libcronet。每次发布同时附带 `SHA256SUMS` 校验文件。

## 图形客户端

图形客户端基于 reF1nd 客户端维护，与命令行程序使用同一提交的内核构建，版本号保持一致。发布默认不构建图形客户端；需要时在 Actions 中手动运行 `xiaobaf14g release` 工作流，并取消勾选 `skip_gui`。

| 客户端 | 平台 | 源码仓库 | 安装包 |
|---|---|---|---|
| SFA | Android | [MiChongs/sing-box-for-android](https://github.com/MiChongs/sing-box-for-android)（`xiaobaf14g-testing`） | APK：标准版（Android 7.0 及以上）、legacy 版（Android 5.0 及以上） |
| SFW | Windows x64 / x86 / arm64 | [MiChongs/sing-box-for-desktop](https://github.com/MiChongs/sing-box-for-desktop)（`xiaobaf14g-dev`） | `.exe` 安装程序 |
| SFL | Linux x64 / arm64 / armv7l | [MiChongs/sing-box-for-desktop](https://github.com/MiChongs/sing-box-for-desktop)（`xiaobaf14g-dev`） | `.deb`、`.rpm`、`.pkg.tar.zst` |

签名说明：

- SFA 使用发布密钥签名，应用包名为 `io.reF1nd.sfa`。
- SFW 使用自签名代码签名证书，安装时 Windows SmartScreen 将提示未知发布者；应用内更新要求新旧版本使用同一证书签名。
- SFL 的 `.deb` 与 `.rpm` 安装包使用 GPG 签名，公钥 `SFL-signing-key.asc` 随 Release 发布，可通过 `rpm --import` 或 `debsig-verify` 校验；`.pkg.tar.zst` 安装包未签名。

## 从源码构建

[third_party](third_party/README.md) 中保留了与 beta.7 同步的四个定制 Go 模块，构建时请保留这些目录。

发布构建当前使用 Go 1.27.5，构建标记与链接器参数分别维护在 `release/DEFAULT_BUILD_TAGS_*` 与 `release/LDFLAGS` 中。以 Linux、macOS 或 FreeBSD 为目标时，可使用以下命令构建：

```bash
go build -trimpath \
  -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS)" \
  -ldflags "-s -w -buildid= $(cat release/LDFLAGS)" \
  ./cmd/sing-box
```

- 以 Windows 为目标时，改用 `release/DEFAULT_BUILD_TAGS_WINDOWS`，并移除其中的 `with_naive_outbound`。在构建主机上运行 `go run ./cmd/internal/stage_wintun amd64 .` 可将 Wintun 和许可证复制到当前目录，按目标架构替换 `amd64`。
- 在标记列表末尾追加 `,with_ebpf`（仅 Linux 与 Android）或 `,with_easytier`，即可启用对应功能。
- 通过 `-ldflags "-X github.com/sagernet/sing-box/constant.Version=<版本>"` 写入版本号。
- 以 `amd64` 为目标时，可设置 `GOAMD64=v3` 或 `GOAMD64=v4` 构建针对新型处理器优化的版本。

仓库附带的 `build-all.sh` 以 `CGO_ENABLED=0` 并行交叉编译 15 个桌面目标，产物输出至 `dist/`。依赖 CGO 的目标（`linux-amd64-v3-glibc`、`linux-arm64-musl`）以及 Android 与图形客户端仅在 CI 中构建。

## 文档

文档站 <https://michongs.github.io/sing-box/> 基于上游 [SagerNet/sing-box.sagernet.org](https://github.com/SagerNet/sing-box.sagernet.org) 构建，提供简体中文与英文，内容同步上游最新文档并包含本分支的全部扩展功能。源码位于 [`docs-site/`](./docs-site)。

- [分支特性](https://michongs.github.io/sing-box/zh-Hans/docs/features/) · [升级到 beta.7](https://michongs.github.io/sing-box/zh-Hans/docs/migration/#fork-beta7) · [更新日志](https://michongs.github.io/sing-box/zh-Hans/docs/changelog/)
- 入门：[下载与安装](https://michongs.github.io/sing-box/zh-Hans/docs/installation/releases/) · [从源码构建](https://michongs.github.io/sing-box/zh-Hans/docs/installation/build-from-source/) · [配置总览](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/)
- [Smart 出站组](https://michongs.github.io/sing-box/zh-Hans/docs/smart/) · [订阅 Provider](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/provider/) · [Clash 转换](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/provider/clash/) · [Clash API](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/experimental/clash-api/)
- 协议：[AnyX](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/anyx/) · [QUICX](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/quicx/) · [Nowhere](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/nowhere/) · [mieru](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/mieru/) · [XHTTP](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/shared/v2ray-transport/#xhttp) · [TLS（含幻影 TLS）](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/shared/tls/)
- 代理组：[nested](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/nested/) · [loadbalance](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/loadbalance/) · [URLTest](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/urltest/) · [pass](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/outbound/pass/)
- 网络：[EasyTier 端点](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/endpoint/easytier/) · [eBPF 入站](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/inbound/ebpf/) · [预匹配](https://michongs.github.io/sing-box/zh-Hans/docs/configuration/shared/pre-match/)
- 上游文档：<https://sing-box.sagernet.org>

## 许可证

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```
