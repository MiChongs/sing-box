### 结构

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

  ... // 选择器字段
}
```

nested 组实现两跳链式代理：每个连接先经过 `detour`（入口），再到所选的出口。它是一个成员经 `detour` 拨号的 [选择器](/zh/configuration/outbound/selector/)。

组为每个出口（静态出站与 provider 节点）在出站管理器中注册成员出站 `<出口标签>@<组标签>`。真正拨号的出站（出口配置的副本，`detour` 设为入口）在第一次经该成员连接或测延迟时才创建，因此有几百个节点的 provider 只为实际用到的节点付出副本开销。出口仍是同一个出站或配置不变时成员保持不变，provider 更新配置时重建。原出站仍然直接拨号。

出口可以是组（selector、urltest、loadbalance 等）：每个连接链接该组此刻使用的节点；若该节点本身也是出口，二者共享同一个副本。在拨号时才挑选节点的组（`smart`）不能被链接。

`direct` 与 `block` 成员按原样使用。拿不到配置的出口（端点、其他 nested 组的成员）无法复制到入口之后，其成员会拒绝连接，而不是直接拨号。

组本身或 `detour` 退化为 `Compatible`（没有可用成员）时，组会阻断所有连接，避免直连出口泄露真实 IP，或让入口看到未封装的出口流量。

### Clash API

组以 `Selector` 类型上报，以便 metacubexd、zashboard、Yacd 等面板切换，并附带 `nested: true`、`detour`（入口标签）与 `detourNow`（入口当前使用的节点）。成员附带 `nestedGroup` 与 `exit`，其延迟记录是整条链的延迟。成员出现在 `/proxies` 中，但不在 `GLOBAL` 列表里。

`exit-a` 与 `exit-a@chain` 选择的是同一个成员。

### 字段

#### detour

==必填==

入口出站的标签，不能是组自身。

#### outbounds / providers / default / ...

参阅 [选择器](/zh/configuration/outbound/selector/)。`outbounds` 与 `providers` 至少填一个。
