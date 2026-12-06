# Third-Party Notices

FragMirage is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** (see [LICENSE](LICENSE)).

This project incorporates or dynamically links against the following third-party open-source packages and native libraries. We gratefully acknowledge their authors and contributors.

## Managed & Native Dependencies

| Component | Version | License | Upstream Repository / Homepage |
| :--- | :--- | :--- | :--- |
| **WinDivert (`Native.WinDivert`)** | `2.2.2` | `LGPL-3.0-or-later` / `GPL-2.0-only` (dual-licensed) | https://github.com/basil00/WinDivert |
| **YARP (`Yarp.ReverseProxy`)** | `2.2.0` | `MIT` | https://github.com/microsoft/reverse-proxy |
| **Avalonia UI (`Avalonia`, `Avalonia.Desktop`, `Avalonia.Fonts.Inter`)** | `11.2.3` | `MIT` | https://github.com/AvaloniaUI/Avalonia |
| **FluentAvaloniaUI** | `2.2.0` | `MIT` | https://github.com/amwx/FluentAvalonia |
| **CommunityToolkit.Mvvm** | `8.3.2` | `MIT` | https://github.com/CommunityToolkit/dotnet |
| **Microsoft.Extensions.Hosting.WindowsServices** | `8.0.1` | `MIT` | https://github.com/dotnet/runtime |
| **xUnit (`xunit`, `xunit.runner.visualstudio`)** | `2.9.2` / `2.8.2` | `Apache-2.0` | https://github.com/xunit/xunit |
| **Microsoft.NET.Test.Sdk** | `17.11.1` | `MIT` | https://github.com/microsoft/vstest |

## Optional Runtime Data Sources

| Component | Usage | License | Upstream Repository |
| :--- | :--- | :--- | :--- |
| **MetaCubeX/meta-rules-dat** | On-demand GeoSite domain list expansion (`.list`) | `GPL-3.0-or-later` | https://github.com/MetaCubeX/meta-rules-dat |

## Technical Inspiration & Prior Art

FragMirage's packet-level DPI bypass mechanisms (`L1`–`L4` TCP/TLS fragmentation, out-of-order transmission, and low-TTL/bad-checksum decoy injection) are clean-room C# implementations inspired by the open-source research and techniques pioneered by:

- **zapret** (`MIT`) — https://github.com/bol-van/zapret
- **GoodbyeDPI** (`Apache-2.0`) — https://github.com/ValdikSS/GoodbyeDPI

## License Compliance Notes

- **WinDivert (`LGPL-3.0-or-later`)**: `WinDivert.dll` and the WHQL-signed `WinDivert64.sys` kernel driver are distributed unmodified alongside `FragMirage.Daemon` and loaded dynamically at runtime via P/Invoke. Users may replace the WinDivert binaries with any ABI-compatible build from the upstream project.
- **MIT / Apache-2.0 Components**: All MIT and Apache-2.0 licensed NuGet packages are compatible with `GPL-3.0-or-later` distribution and retain their respective copyright notices in their distributed assemblies.
