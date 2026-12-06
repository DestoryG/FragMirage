<div align="center">

<img src="logo.svg" alt="FragMirage Logo" width="112" height="112" />

# FragMirage

**现代跨平台内核级直连加速、DPI 分片绕过与多 CDN 边缘优选引擎**
*告别霸占 443 端口、告别篡改 Hosts、告别残血规则库*

[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg?style=flat-square)](LICENSE)
[![.NET 8 LTS](https://img.shields.io/badge/.NET-8.0%20LTS-512BD4?style=flat-square&logo=dotnet)](https://dotnet.microsoft.com/)
[![UI: Avalonia + FluentAvalonia](https://img.shields.io/badge/UI-Avalonia%2011%20%2B%20WinUI%203-0078D4?style=flat-square)](https://avaloniaui.net/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20%7C%20Linux%20(v1.1)-2ea44f?style=flat-square)]()
[![Community Workshop](https://img.shields.io/badge/Workshop-Community%20Rules-f59e0b?style=flat-square)](https://github.com/DestoryG/FragMirage-Community-Rules)

[核心特性](#-核心特性) • [方案对比](#-为什么造这个轮子) • [防 MITM 安全沙箱](#-安全设计mirage-四道防-mitm-硬闸门) • [架构概览](#-架构概览) • [构建与运行](#-构建与运行) • [创意工坊](#-社区创意工坊)

</div>

---

## 📖 FragMirage 是什么？

**FragMirage**（**Frag**mentation + **Mirage**）是一款基于 **C# / .NET 8** 全栈构建的开源本地网络直连优化平台。它将**驱动级 TCP/TLS 乱序分片（`Frag`）**、**零端口冲突的 YARP 动态反代（`Mirage`）** 与 **多维 CDN 边缘节点优选（`EdgeOpt`）** 融于一体，无需任何外部 VPS 中转服务器，一次性解决目标站点 **“连不上（SNI 阻断 + DNS 污染）”** 与 **“连不好（泛播绕路高延迟）”** 两大痛点。

> [!IMPORTANT]
> **FragMirage 不是什么？**
> - **不是 VPN / 代理翻墙工具**：不包含任何远程中转服务器协议，也不会隐藏你的真实公网 IP。
> - **生效物理前提**：目标站点必须存在三层路由可达的公网或 CDN 边缘 IP（仅遭受 DNS 污染、明文 SNI 阻断或默认泛播路由劣化）。对于整个自治系统（ASN）所有公网 IP 均被三层路由黑洞封锁且未接入公有 CDN 的站点（如 Telegram、Google、Wikipedia 等），纯本地直连工具在物理上无法建立连接。

---

## ⚖️ 为什么造这个轮子？

在纯本地直连工具领域，现有方案长期处于功能割裂状态：

| 维度对比 | Steamcommunity 302 | Watt Toolkit | GoodbyeDPI | Sheas Cealer | **FragMirage** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **完全开源** | ❌ 闭源 | ✅ GPLv3 | ✅ Apache 2.0 | ❌ 仅源码可见 | **✅ GPL-3.0-or-later** |
| **不霸占本地 `443` / `80` 端口** | ❌ 强占 443 | ❌ 常见冲突 | ✅ 不占端口 | ✅ 不占端口 | **✅ 仅占高位回环口** |
| **免改系统 `hosts` / 崩溃零残留** | ❌ 写死 Hosts | ❌ 改 Hosts/代理 | ✅ 驱动接管 | ✅ 仅启动参数 | **✅ 纯驱动透明拦截** |
| **Git / Steam / CLI 全软件生效** | ⚠️ 仅精确域名 | ⚠️ 规则受限 | ✅ 全局生效 | ❌ 仅 Chromium | **✅ 全软件 + 泛域名 + 非 443 端口** |
| **免装根证书穿透强 SNI 校验** | ❌ 强校验报错 | ❌ 必须装 CA | ✅ 包级分片 | ❌ 伪造参数 | **✅ Frag 引擎零证书直连** |
| **多 CDN 泛播 / 区域单播优选** | ✅ 支持 | ⚠️ 较弱 | ❌ 不选 IP | ❌ 无 | **✅ Anycast + GeoDNS ECS + CleanDoH** |
| **内置零 VPS 防污染 DoH 自举** | ❌ 依赖外部 | ⚠️ 易被阻断 | ❌ 不处理 DNS | ❌ 需手动配 | **✅ 流层切片自举破死锁** |

---

## ✨ 核心特性

### 1. 双引擎协同：`Frag` 包级切片 + `Mirage` 海市蜃楼
- **`Frag`（传输层包级切片引擎）**：**零根证书侵入**、100% 保留客户端原生 TLS 指纹（JA3/JA4）。支持：
  - `L1` TLS 记录切分 / 多段微记录碎切片（`L1_MultiRecordChunk`，支持 SNI 区间 `4~12`B 随机微切片 + 异步抖动节拍）
  - `L2` TCP SNI 偏移精准拆包
  - `L3` TCP 逆序乱序发包
  - `L4` 伪造诱饵包注入（支持 `BadSum` 错校验和、基于入站 SYN-ACK 跳数估算的 `Auto-TTL`、`WrongSeq`、`Md5Sig`）
  - 内置 **`FragAutoTuner`** 一键实测筛选当前运营商下成功率最高、首包延迟（TTFB）最低的最轻量策略，轻松穿透开启严格 SNI 校验的 Cloudflare 站点与任意高位端口（如 `*.hath.network:8443` / `:28500`）。
- **`Mirage`（应用层 YARP 动态反代引擎）**：固定监听内部高位回环端口（默认 `127.0.0.1:28443` HTTPS + `127.0.0.1:28080` HTTP 自动升级 HSTS），**绝不绑定本机 `443` / `80` 端口**，把端口彻底留给 Nginx / Docker / WSL。专为需要空 SNI、借壳前置 SNI 或可信 CDN 302 换源的场景兜底。
- **QUIC (`UDP/443`) 极速控制**：支持按规则注入 `ICMP Port Unreachable` 毫秒级触发浏览器无感回退 TCP，告别漫长的 QUIC 超时转圈。

### 2. `EdgeOpt` 多维边缘节点优选（不止于 Cloudflare）
- **真·全局泛播扫描（`Anycast CIDR`）**：针对 **Cloudflare**、**Fastly（支持第 3 字节模 4 业务切片隔离）** 执行水塘抽样 + 异步 TCP RTT 握手 + TLS/HTTP TTFB 两阶段评分。
- **区域单播采集（`GeoDNS + RFC 7871 ECS`）**：针对不可盲扫的 **Akamai**、**CloudFront**，内置二进制 EDNS0 Client Subnet 报文构造器，模拟多地区子网采集边缘节点并自动剔除 `400/403` 错配 IP。
- **自举式防污染 DoH（`CleanDoH`）**：通过 `BootstrappedDohClient` + `TlsFragmentingStream` 本地自举连接无污染 DoH，彻底打破“海外 DoH 被阻断、国内 DoH 被污染”的鸡生蛋死锁，并支持按子域名独立缓存解析。
- **自定义静态 IP 池**：支持在 UI 中一键添加自定义 IP 或 CIDR 测速池并实时复用。

### 3. 纯粹的内核/驱动级透明拦截与特权隔离
- **解决 SYN 与 ClientHello 时序悖论**：按需拦截 `UDP/53` 仅对命中 `DomainTrie` 的域名分配 `198.18.0.0/15`（Scoped FakeIP），配合状态化双向 NAT 映射至最优 IP（未命中流量与游戏联机 100% 原样直通）；同时保留公网直连 IP 的明文 SNI 首包嗅探兜底，并预留 Linux `nftables/nfqueue`（`SO_MARK = 0x464d` + `SO_ORIGINAL_DST`）零改造边界。
- **严格进程特权分离**：桌面前端 `FragMirage.App`（Avalonia 11 + FluentAvalonia WinUI 3 + Mica 材质）以**普通无特权用户**运行；所有驱动与证书操作收归独立后台服务 `FragMirage.Daemon`，通过 ACL 加固的 Named Pipe IPC 通信。退出即清理驱动句柄与 DNS 缓存，**永不触碰系统 `hosts` 文件与系统代理设置**。

---

## 🛡️ 安全设计：Mirage 四道防 MITM 硬闸门

仅使用 `Frag` 规则时，**完全不需要安装任何本地根证书**。对于启用 `Mirage` 的社区规则，`FragMirage.Daemon` 在编译期代码层强制执行四道**不可被 JSON 绕过**的安全沙箱闸门：

| 闸门 | 机制名称 | 防护目标与实现要点 |
| :---: | :--- | :--- |
| **Gate 1** | **强制 WebPKI 链 + 自签 CA 拉黑** | 首次启用时每机动态生成唯一 `ECDSA P-256` 本地根证书；社区规则无法通过 `verifyUpstreamCert: false` 跳过校验，并在回调中显式拉黑本地根证书指纹，杜绝回环自签信任。 |
| **Gate 2** | **枚举锁死 `UpstreamCertPolicy`** | 禁止社区规则自由填写 `allowedCertDomains`；仅允许 `StrictTargetDomain`（默认，严校目标域名 SAN）或 `VendorSharedEdgeCert`（仅限空 SNI + 编译期写死的官方 CDN 共享边缘证书多级后缀）。 |
| **Gate 3** | **编译期官方 ASN 超网段围栏** | `CdnVendorTrustBaseline` 内置 Cloudflare / Fastly / Akamai / CloudFront 官方根 BGP 超网段；任何私人 VPS 越界 IP 在池注册、刷新与拨号前均被拦截熔断并记录安全告警。 |
| **Gate 4** | **ECDSA P-256 验签 + 动作限制** | 工坊 `dist/index.json` 必须通过内置公钥的 `ECDSA P-256` 验签，所有规则与池文件均通过不可变 `@{commitSha}` 拉取并逐文件校验 `SHA-256`；`Redirect302` 限制可信 CDN 后缀，`StaticRespond` 限制 `application/json` / `text/plain`（≤4KB）。 |

---

## 🧩 社区创意工坊

FragMirage 核心引擎与站点规则完全解耦，通过内置 **创意工坊（Workshop）** 在线对接社区规则库 **[DestoryG/FragMirage-Community-Rules](https://github.com/DestoryG/FragMirage-Community-Rules)**：

- **零预置池自举拉取**：内置四路镜像竞速（`cdn.jsdelivr.net`、`fastly.jsdelivr.net`、`testingcf.jsdelivr.net`、`raw.githubusercontent.com`），搭配 `BootstrappedDohClient` + `TlsFragmentingStream` 开箱穿透 SNI 阻断。
- **引用计数依赖管理**：安装单条规则或懒人合集包（Pack）时自动拉取并预热依赖的 CDN 地址池；卸载规则时自动递减引用计数，归零且未被本地/用户规则引用时自动清理；`rules/user/` 下的个人调优覆盖在工坊更新后完整保留。

---

## 🏗️ 架构概览

```mermaid
flowchart TD
    App["FragMirage.App<br/>(Avalonia 11 + FluentAvalonia, 无特权)"]
    IPC["Named Pipe / UDS IPC (JSON + SSE)"]
    Daemon["FragMirage.Daemon (独立系统服务 / 守护进程)"]
    Rules["Rules & Workshop Manager<br/>(DomainTrie + ECDSA P-256 验签 + RefCount GC)"]
    EdgeOpt["EdgeOpt<br/>(Anycast CIDR + GeoDNS ECS + Bootstrapped CleanDoH)"]
    Ingress["ITransparentInterceptor<br/>(Windows WinDivert / Linux nfqueue [v1.1])<br/>SelfPortRegistry / SO_MARK 防环 → Scoped FakeIP (198.18/15) → NAT"]
    Frag["Frag Engine (免证书直连)<br/>PacketFragManipulator L1~L4 + AutoTuner + QUIC"]
    Mirage["Mirage Engine (四道防 MITM 沙箱)<br/>Kestrel + YARP @ 127.0.0.1:28443 / 28080"]

    App <--> IPC <--> Daemon
    Daemon --> Rules
    Daemon --> EdgeOpt
    Rules --> Ingress
    EdgeOpt --> Ingress
    Ingress -->|"Frag 规则 (任意 TCP 端口)"| Frag
    Ingress -->|"Mirage 规则 (NAT + INatSessionLookup)"| Mirage
```

---

## 🚀 构建与运行

### 环境要求
- **.NET 8.0 SDK**
- **Windows 10 / 11 x64**（运行 `FragMirage.Daemon` 需管理员权限以加载 WHQL 签名的 `WinDivert` 驱动；Linux `nftables/nfqueue` 后端计划于 v1.1 推出）

### 编译、测试与一键打包

```powershell
# 克隆仓库
git clone https://github.com/DestoryG/FragMirage.git
cd FragMirage

# 严格模式编译（零警告）并运行全量单元与集成测试
dotnet build FragMirage.sln -c Release -warnaserror
dotnet test FragMirage.sln -c Release

# 一键打包 win-x64 发布包（输出至 dist/win-x64，自动包含 Daemon、App 与 WinDivert 驱动）
powershell -ExecutionPolicy Bypass -File ./scripts/publish-win-x64.ps1
```

---

## 📄 开源协议与第三方声明

- 本项目采用 **[GNU General Public License v3.0 or later (GPL-3.0-or-later)](LICENSE)** 开源协议。
- 完整的第三方开源依赖清单与许可证声明请参阅 **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)**。

特别感谢以下优秀开源项目与社区生态提供的底层组件与技术启发：
- [basil00/WinDivert](https://github.com/basil00/WinDivert) (`LGPL-3.0-or-later`)
- [microsoft/reverse-proxy (YARP)](https://github.com/microsoft/reverse-proxy) (`MIT`)
- [AvaloniaUI/Avalonia](https://github.com/AvaloniaUI/Avalonia) & [amwx/FluentAvalonia](https://github.com/amwx/FluentAvalonia) (`MIT`)
- [bol-van/zapret](https://github.com/bol-van/zapret) (`MIT`) & [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) (`Apache-2.0`)
- [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) (`GPL-3.0-or-later`)
