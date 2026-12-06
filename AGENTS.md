# AGENTS.md — FragMirage Workspace Rules for Antigravity

You are building **FragMirage**, a high-performance network DPI-bypass (`Frag`), reverse-proxy (`Mirage`), and CDN IP optimizer (`EdgeOpt`) written in C# (.NET 8, Avalonia 11, FluentAvalonia v2, YARP, WinDivert). Read `ARCHITECTURE.md` and `ARCHITECTURE_S302_SUPPLEMENT.md` before modifying any project; all modules MUST comply with both specifications.

## 1. Non-Negotiable Architectural Invariants
1. **Strict Privilege & Process Boundary**:
   - `FragMirage.App` MUST NEVER P/Invoke `WinDivert`, install root certificates, or require `requireAdministrator` in its `app.manifest`. All privileged operations live strictly inside `FragMirage.Daemon` and its backend modules, invoked over the Named Pipe IPC (`FragMirage.Ipc`).
2. **Zero Loopback Storms (`SelfPortRegistry` & Linux `SO_MARK`)**:
   - Every outbound `Socket` or `SocketsHttpHandler` created inside `Daemon` (`EdgeOpt` probers, `Mirage` YARP forwarders, `FragAutoTuner`, `Rules` updater) MUST bind a local port and register it with `ISelfPortRegistry` **before** calling `ConnectAsync`. On Linux, `DaemonSocketFactory` additionally marks outbound sockets with `SO_MARK = 0x464d`.
   - `WinDivertInterceptor` MUST check `ISelfPortRegistry.IsSelfPort(srcPort)` before any rule or NAT processing.
3. **Never Bind Privileged Port `443` or `80`**:
   - `MirageEngineHost` (Kestrel + YARP) MUST NEVER bind port `443` or `80` on any interface. It listens strictly on local loopback high ports (default `127.0.0.1:28443` HTTPS + `127.0.0.1:28080` HTTP upgrade), receiving NAT/Redirect traffic exclusively from `ITransparentInterceptor`.
4. **Cross-Platform Hygiene**:
   - Isolate all Windows-specific APIs (`WinDivert`, `X509Store` LocalMachine flags, `DnsFlushResolverCache`) inside `FragMirage.Ingress.Windows` or `#if WINDOWS` / `OperatingSystem.IsWindows()` guards. Core libraries (`Contracts`, `Rules`, `EdgeOpt`, `Engine.Mirage`, `App`) MUST build cleanly on both `win-x64` and `linux-x64`.

## 2. Low-Level Networking & Memory Safety Rules
1. **Packet Buffer Allocation**:
   - On the `WinDivert` hot path (`FragMirage.Ingress.Windows` & `FragMirage.Engine.Frag`), DO NOT allocate `byte[]` per packet on the managed heap. Use stack-allocated `Span<byte>` / `ArrayPool<byte>.Shared` and pinned native buffers (`65535` bytes per worker thread).
2. **Packet Checksum Integrity**:
   - Whenever modifying IP addresses (NAT), TCP sequence numbers, TCP flags, TTL, or splitting payloads, ALWAYS call `WinDivertHelperCalcChecksums` before `WinDivertSend` — **EXCEPT** when generating an intentional `BadSum` fake packet in `L4`, where you MUST calculate valid checksums first and then deliberately invert `tcpHeader->Checksum ^= 0xFFFF`.
3. **Clean Kernel Handle Teardown**:
   - On `Daemon` shutdown (`SIGTERM` / `AppDomain.ProcessExit` / `ServiceBase.OnStop`), cleanly stop `ITransparentInterceptor` (closing all `WinDivert` handles), stop `MirageEngineHost`, and flush OS DNS caches so no stale `198.18.0.0/15` FakeIP entries linger. FragMirage never modifies OS `hosts` files or Windows System Proxy settings.
4. **TLS Certificate Hygiene**:
   - Never ship hardcoded `.pfx` / private keys in source code or embedded resources. Generate `FragMirage Local Root CA` dynamically per machine using `ECDsa.Create(ECCurve.NamedCurves.nistP256)`.
   - Never blindly `return true` in `RemoteCertificateValidationCallback` unless `rule.Connection.MirageOptions.VerifyUpstreamCert == false`. When `true`, validate the certificate chain and verify SANs against `AllowedCertDomains` or the original domain.

## 3. C# & UI Coding Standards
- **Target Framework**: `net8.0` across all libraries, `Daemon`, `App`, and `Tests`.
- **JSON Serialization**: Use `System.Text.Json` Source Generation (`[JsonSerializable]`) in `FragMirage.Contracts` for `RuleDocument`, IPC DTOs, and `ManifestDocument` (`PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase`, `WriteIndented = true`).
- **UI Architecture (`FragMirage.App`)**:
  - Use `CommunityToolkit.Mvvm` (`[ObservableProperty]`, `[RelayCommand]`). Zero business logic in `.axaml.cs` code-behind.
  - Use `FluentAvaloniaUI` (`FA:NavigationView`, `FA:SettingsExpander`, `FA:InfoBar`, `FluentAvaloniaTheme` following system Light/Dark + Mica backdrop on Windows 11).
  - Throttle incoming SSE telemetry updates on an `Avalonia.Threading.DispatcherTimer` (200ms UI flush interval) so high packet rates never freeze the UI thread.

## 4. Verification Protocol After Every Phase
- Run `dotnet build FragMirage.sln -c Release -warnaserror` and ensure **0 warnings, 0 errors**.
- Run `dotnet test FragMirage.sln -c Release` and ensure all unit tests pass before declaring a task complete.
- Do not leave placeholder `throw new NotImplementedException()` in any active V1 module (`FragMirage.Ingress.Linux` is the sole permitted stub with explicit `PlatformNotSupportedException("Linux nfqueue scheduled for v1.1")`).