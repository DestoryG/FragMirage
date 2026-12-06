# FragMirage Architecture Specification (v1.0)

## 1. System Positioning & Core Decisions
**FragMirage** is a modular local network acceleration and DPI/SNI bypass platform combining packet-level TLS manipulation (**Frag**) with dynamic SNI-rewriting reverse proxy (**Mirage**) and multi-CDN endpoint optimization (**EdgeOpt**).

### Locked Architectural Decisions (V1)
1. **Privilege Separation (Daemon + Unprivileged GUI)**:
   - `FragMirage.Daemon`: Runs as a privileged Windows Service (`LocalSystem`) or elevated console host during debugging. Owns `WinDivert` handles, Certificate Store writes, and internal loopback high-port `Mirage` hosting (`127.0.0.1:28443`). Never modifies OS `hosts` files or Windows System Proxy settings.
   - `FragMirage.App`: Runs under the standard interactive desktop token (`Avalonia 11` + `FluentAvaloniaUI v2`, WinUI 3 aesthetic). Communicates with `Daemon` exclusively via Kestrel **Named Pipe** (`\\.\pipe\FragMirage.Ipc` on Windows; reserved `/run/fragmirage/ipc.sock` UDS on Linux).
2. **Pure Kernel/Driver Transparent Interception (Windows V1 First, Linux Reserved)**:
   - V1 focuses exclusively on driver/kernel-level transparent interception (`WinDivert` in `FragMirage.Ingress.Windows`). Legacy compromise ingress modes (`HostsRedirector` and `LocalProxyServer`) are intentionally omitted.
   - `FragMirage.Ingress.Linux` (`nftables` + `nfqueue` with `SO_MARK = 0x464d` bypass and `SO_ORIGINAL_DST` FakeIP reverse-lookup via `INatSessionLookup`) is defined at the interface boundary (`ITransparentInterceptor` + `INatSessionLookup`) as a zero-rework Phase-2 plug-in module.
3. **Full-Scope V1 Feature Matrix**:
   - **Unified Transparent Ingress**: Windows `WinDivert` (V1) & Linux `nftables/nfqueue` (reserved v1.1), with internal `Mirage` strictly on `127.0.0.1:28443` (HTTPS) and `127.0.0.1:28080` (HTTP-to-HTTPS upgrade).
   - **EdgeOpt Pipelines**: `AnycastCidrScanner` (Cloudflare, Fastly) + `GeoDnsEcsCollector` (Akamai, CloudFront via EDNS Client Subnet DoH) + `CleanDoh` (bootstrapped anti-poisoning DoH) + `Static` custom IP pools.
   - **2 Connection Engines**: `Frag` (packet-level `L1~L4` DPI bypass via `PacketFragManipulator` + Auto-Tuner + QUIC Policy; stream-layer `TlsFragmentingStream` reserved for internal `BootstrappedDohClient` and YARP non-empty SNI upstream handshakes) and `Mirage` (Embedded Kestrel + YARP + Dynamic ECDSA Certs + Upstream SNI Override).
   - **Atomic Rules**: Flat `rule_xxxx.json` files split across `rules/builtin/` (online SHA-256 manifest sync) and `rules/user/` (priority override).

---

## 2. Solution & Module Topology

~~~text
FragMirage.sln (.NET 8 LTS)
├── Directory.Build.props                # LangVersion=latest, Nullable=enable, AllowUnsafeBlocks=true (selected)
├── src/
│   ├── FragMirage.Contracts/            # DTOs, JSON Source-Gen Schemas, IPC Contracts, Core Interfaces
│   ├── FragMirage.Rules/                # Atomic rule_xxxx.json loader, DomainTrie, Priority Merger, Online Updater
│   ├── FragMirage.EdgeOpt/              # Anycast CIDR sampler, GeoDNS DoH+ECS collector, RTT/TTFB Speedtest Pool
│   ├── FragMirage.Engine.Frag/          # ClientHello parser, L1-L4 DPI bypass, QUIC blocker/faker, FragAutoTuner
│   ├── FragMirage.Engine.Mirage/        # Kestrel + YARP dynamic config, Root/Leaf CA manager, Custom SocketsHttpHandler
│   ├── FragMirage.Ingress/              # Transparent IngressOrchestrator, DaemonSocketFactory (SelfPort + SO_MARK), SelfPortRegistry
│   ├── FragMirage.Ingress.Windows/      # WinDivert P/Invoke, Scoped FakeIP (198.18.0.0/15) DNS + Stateful NAT + INatSessionLookup + SNI Fallback
│   ├── FragMirage.Ingress.Linux/        # Reserved stub implementing ITransparentInterceptor + INatSessionLookup (SO_MARK 0x464d + SO_ORIGINAL_DST)
│   ├── FragMirage.Daemon/               # Windows Service / systemd Host, Kestrel NamedPipe IPC Server
│   └── FragMirage.App/                  # Avalonia + FluentAvalonia MVVM Desktop Client
└── tests/
    └── FragMirage.Tests/                # xUnit tests for DomainTrie, ClientHello Slicer, ECS Wire Builder, Checksums
~~~

Strict Dependency Direction:
`App` -> `Contracts` <- `Daemon` -> (`Ingress*`, `Engine.Frag`, `Engine.Mirage`, `EdgeOpt`, `Rules`) -> `Contracts`.
Modules under `src/` MUST NOT reference each other concretely; cross-module collaboration happens through interfaces in `FragMirage.Contracts` orchestrated by `Daemon` / `Ingress`.

---

## 3. Core Technical Mechanisms & Paradox Resolutions

### 3.1 Loopback Storm Prevention (`SelfPortRegistry` & Linux `SO_MARK`)
When `Daemon` initiates outbound probes (`EdgeOpt`), YARP upstream connections (`Mirage`), or DoH queries, the transparent interceptor MUST NOT re-intercept `Daemon`'s own packets:
- **Windows (`SelfPortRegistry`)**: Maintain a lock-free `SelfPortRegistry` (`ushort` indexed `Volatile` array `long[65536]` storing expiration ticks). Every outbound socket created inside `Daemon` binds an ephemeral local port via `DaemonSocketFactory` and registers `localEndPoint.Port` **before** calling `ConnectAsync`. `WinDivertInterceptor` checks `SelfPortRegistry.IsSelfPort(srcPort)` as its very first `O(1)` filter step and immediately re-injects self-originated packets unmodified.
- **Linux (`SO_MARK = 0x464d`)**: `DaemonSocketFactory` marks outbound sockets with `SO_MARK = 0x464d` (`TransparentInterceptorOptions.LinuxOutboundSocketMark`) so future `nftables` rules skip Daemon-originated traffic directly in kernel space.

### 3.2 Resolving the SYN vs. ClientHello Paradox (`ITransparentInterceptor`)
In transparent mode, an application's `TCP SYN` carries no domain name, making IP redirection impossible if waiting until `ClientHello`. FragMirage resolves this with a **Dual-Path Hybrid Pipeline**:

1. **Primary Path — Scoped FakeIP (`198.18.0.0/15`) + Companion UDP 53 Responder**:
   - `WinDivert` intercepts outbound `udp.DstPort == 53`.
   - If the DNS `QNAME` does **not** match any enabled rule in `DomainTrie`, the packet is re-injected untouched (zero pollution to normal traffic/games).
   - If `QNAME` matches an enabled rule, `FakeIpTable` allocates a bidirectional mapping `198.18.x.y <-> (Domain, RuleId)` and synthesizes a DNS `A` response (`TTL = 10s`, `AAAA` returns empty `NOERROR` so dual-stack clients prefer IPv4 FakeIP cleanly).
   - When the client sends `SYN` to `198.18.x.y:443`, `WinDivert` looks up `FakeIpTable`:
     - **`Mirage` Rule**: Stateful NAT rewrites `198.18.x.y:443` <-> `127.0.0.1:28443` (local Kestrel YARP high port). `Mirage` correlates the client source port (Windows) or `SO_ORIGINAL_DST` FakeIP (Linux) via `INatSessionLookup` to obtain `(Domain, RuleId)` even when SNI is omitted.
     - **`Frag` Rule**: Stateful NAT rewrites `198.18.x.y:443` <-> `EdgeOpt.GetBestIpForDomain(Rule.PoolKey, Domain):443`, and inspects the first TLS payload packet on that 5-tuple to apply packet-level `Frag` (`L1–L4`) splitting/disordering/fake injection.
2. **Fallback Path — Direct SNI Inspection (Hardcoded IP / DoH Bypass)**:
   - For outbound `tcp.DstPort == 443` to real public IPs, `WinDivert` inspects the first payload packet (`tcp.PayloadLength > 40` starting with `0x16 0x03`).
   - Extracts SNI via zero-allocation `TlsClientHelloParser`. If matched to a `Frag` rule, applies L2–L4 packet manipulation in-place on the existing connection.
   - Known browser DoH bootstrap domains (`dns.google`, `cloudflare-dns.com`, `doh.pub`) can optionally be blocked or bypassed per global settings to ensure browser traffic enters the Scoped FakeIP path.

### 3.3 Loopback High-Port `Mirage` Binding (`127.0.0.1:28443`)
- `MirageEngineHost` NEVER binds privileged port `443` or `80` on any interface.
- Kestrel listens strictly on `127.0.0.1:28443` (HTTPS reverse proxy) and `127.0.0.1:28080` (automatic local HTTP-to-HTTPS `301`/`307` + HSTS upgrade), receiving NAT-redirected flows solely from `ITransparentInterceptor`.

### 3.4 Multi-CDN `EdgeOpt` Dual Pipelines
| Provider Type | Supported CDNs | Discovery Pipeline | Scoring Metric |
| :--- | :--- | :--- | :--- |
| `cidr_anycast` | Cloudflare, Fastly | Reservoir random sampling (`N = 256` IPs per `/24` stride) from built-in/updatable CIDR lists. | Phase 1: Async TCP Connect RTT (Top 16). Phase 2: TLS Handshake + HTTP `HEAD` TTFB & 512KB Range throughput probe. Score = `RTT * 0.6 + TTFB * 0.4`. |
| `geodns_ecs` | Akamai, CloudFront | Constructs raw DNS wire queries with **RFC 7871 EDNS0 Client Subnet (Option Code 8)** across regional client prefixes (Tokyo, Osaka, Hong Kong, Singapore, Seoul, San Jose) sent over HTTPS (`application/dns-message`) to ECS-aware DoH resolvers (`dns.google`, `dns.alidns.com`, `public.dns.iij.jp`) against target CNAMEs (e.g. `*.akamaiedge.net`, `*.cloudfront.net`). | Deduplicates returned regional unicast IPs -> verifies HTTP host acceptance (rejects `400/403` edge mismatches) -> ranks by local TCP RTT + TTFB. |

### 3.5 `Frag` Engine Strategies & `FragAutoTuner`
- **Strategies**:
  - `L1_TlsRecordSplit` / `L1_MultiRecordChunk`: Splits TLS Handshake Records (`0x16`) into 2 or multiple micro-records (`4~12`B over SNI). Stream-layer `TlsFragmentingStream` is reserved for Daemon's internal `BootstrappedDohClient` and YARP non-empty SNI upstream handshakes; client business traffic converges onto packet-level `PacketFragManipulator` (`L1~L4`).
  - `L2_TcpSplitSni`: Splits the TCP packet carrying `ClientHello` into 2 IPv4/IPv6 TCP packets at `SniOffset + 2`, recalculating IP TotalLength, TCP Seq, and IP/TCP checksums (`WinDivertCalcChecksums`).
  - `L3_TcpDisorderSni`: Emits Segment 2 (`Seq = BaseSeq + SplitPos`) first, immediately followed by Segment 1 (`Seq = BaseSeq`), defeating stateless stream reassemblers.
  - `L4_FakePacketDisorder`: Before `L3`, injects a decoy `ClientHello` (`SNI = www.bing.com`) with **either** `BadSum` (deliberately inverted TCP checksum dropped by target NIC) **or** `AutoTtl` (`TTL = Clamp(EstimatedHops - 3, 3, 12)`, estimated from inbound SYN-ACK TTL `64/128/255 - InboundTtl`). Sends real segments after a 1ms spin/timer gap.
- **QUIC (`udp.DstPort == 443`) Policies**:
  - `pass`: Re-inject unmodified.
  - `reject_icmp`: Drop outbound UDP 443 packet (if matched to rule FakeIP or SNI/QUIC Initial CID) and inject inbound **ICMPv4 Destination Unreachable / Port Unreachable (Type 3, Code 3)** so Chromium/curl falls back to TCP in under 1ms instead of timing out.
  - `frag_initial`: Inject 1 short-TTL (`TTL = 3`) 64-byte random UDP decoy packet before re-injecting the real QUIC Initial packet.
- **`FragAutoTuner`**:
  - Locks `EdgeOpt` Top-2 verified IPs -> tests `[L1, L2, L3, L4_BadSum, L4_AutoTtl]` sequentially from lightest to heaviest (3 connections each, 2500ms timeout, sending real TLS `ClientHello` + `HEAD /` for the target domain).
  - Selects the **lowest-level strategy achieving 3/3 (100%) success with minimal median TTFB**, writing the result to a user rule override in `rules/user/`.

### 3.6 `Mirage` Engine (Kestrel + YARP)
- **Certificate Security**:
  - Generates a unique per-machine `FragMirage Local Root CA` (ECDSA P-256, `basicConstraints: CA:TRUE, pathlen:0`, non-exportable private key stored in protected `ProgramData\FragMirage\certs\` ACL-locked to `SYSTEM`/`Administrators`).
  - Leaf certs cached in memory (`ConcurrentDictionary` with LRU cap 512), validity 7 days, signed on-the-fly in `HttpsConnectionAdapterOptions.ServerCertificateSelector`.
- **Upstream Transport**:
  - Custom `IForwarderHttpClientFactory` builds `SocketsHttpHandler` per rule cluster:
    1. `ConnectCallback` connects directly to `EdgeOpt.GetBestIp()` while registering local port in `SelfPortRegistry`.
    2. `SslOptions.TargetHost` is set to `mirageOptions.sniOverride` (supports empty string `""` to omit SNI extension if configured, or benign front domain).
    3. `SslOptions.RemoteCertificateValidationCallback`: Validates chain trust + checks certificate SANs against `mirageOptions.allowedCertDomains` (or original request Host) unless `verifyUpstreamCert == false` is explicitly declared in the rule.

---

## 4. Atomic Rule Schema (`rule_xxxx.json`)

~~~json
{
  "schemaVersion": 1,
  "id": "rule_0001",
  "priority": 100,
  "enabled": true,
  "metadata": {
    "title": "Steam Community & Store (Akamai Shared)",
    "tags": ["gaming", "steam", "akamai"],
    "author": "builtin",
    "updatedAt": "2026-12-05T00:00:00Z"
  },
  "match": {
    "domains": [
      "steamcommunity.com",
      "*.steamcommunity.com",
      "store.steampowered.com"
    ],
    "processes": []
  },
  "quicPolicy": "reject_icmp",
  "ipOptimization": {
    "enabled": true,
    "provider": "geodns_ecs",
    "poolKey": "akamai_steam_edge",
    "probeCname": "steamcommunity-a.akamaihd.net",
    "staticFallbackIps": []
  },
  "connection": {
    "engine": "mirage",
    "fragOptions": {
      "mode": "auto_tuned",
      "lockedStrategy": "L3_TcpDisorderSni",
      "fakePacketMode": "badsum",
      "fallbackToMirage": true
    },
    "mirageOptions": {
      "sniOverride": "",
      "allowedCertDomains": ["*.steamcommunity.com", "steamcommunity.com"],
      "verifyUpstreamCert": true
    }
  }
}
~~~

### Rule Merging & Online Sync Rules
- `rules/builtin/rule_*.json` is managed strictly by the online updater (`manifest.json` containing `{ id, sha256, downloadUrl }`).
- When a user toggles `enabled`, runs `FragAutoTuner`, or customizes options on a builtin rule, `RulesManager` writes a patch/full copy with the **same `id` and higher `priority`** into `rules/user/rule_xxxx.json`.
- At runtime, `RulesManager` merges `user` over `builtin` by `id`, sorts descending by `priority`, and compiles an immutable snapshot (`RuleSnapshot`) swapped atomically via `Interlocked.Exchange`.

---

## 5. IPC Contract (`Daemon` <-> `App`)
- **Transport**: Kestrel listening on Named Pipe `FragMirage.Ipc` (`PipeSecurity` granting `ReadWrite` to `Authenticated Users` and `FullControl` to `Administrators`/`SYSTEM`, rejecting network logon SIDs).
- **Protocol**: JSON-RPC 2.0 / Minimal API over HTTP/2 Named Pipe (`HttpClient` using `SocketsHttpHandler.ConnectCallback` -> `NamedPipeClientStream`):
  - `GET /api/status` & `POST /api/engine/switch` (Start/Stop transparent interception: `WinDivert` | `LinuxNfqueue`).
  - `GET /api/rules`, `PUT /api/rules/{id}`, `POST /api/rules/sync`, `POST /api/rules/{id}/autotune`.
  - `GET /api/edgeopt/pools`, `POST /api/edgeopt/pools/{poolKey}/refresh`.
  - `POST /api/certs/install`, `POST /api/certs/uninstall`, `GET /api/doctor/check`.
  - `GET /api/telemetry/stream` (Server-Sent Events streaming real-time connection hits, active strategy, RTT, and structured logs at max 20fps coalesced batching to avoid UI thread flooding).