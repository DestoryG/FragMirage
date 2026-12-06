\# FragMirage Workshop \& Mirage Anti-MITM Specification



\## 1. Design Context (Decoupled Pool Architecture)

`FragMirage` core does NOT ship hardcoded CDN pool IDs (such as `cloudflare\_v4` or `fastly\_a..d`) or hardcoded site rules. Instead:

\- The engine provides generic, data-driven `EdgeOpt` pool runners and `Rules` executors.

\- Concrete IP pools (`pools/\*.json`), atomic rules (`rules/\*.json`), and starter packs (`packs/\*.json`) are distributed via \*\*`DestoryG/FragMirage-Community-Rules`\*\* and dynamically installed/uninstalled with reference counting.



\---



\## 2. Mirage Engine Anti-MITM Four-Gate Sandbox

While `Frag` rules preserve end-to-end client TLS verification, `Mirage` terminates TLS locally using `FragMirage Local Root CA`. To prevent malicious or compromised community rules from executing MITM attacks, `FragMirage.Daemon` enforces \*\*four immutable code-level gates\*\* (never overridable by JSON):



\### Gate 1: Mandatory WebPKI Chain + Self-CA Blacklist

\- Community rules CANNOT disable upstream certificate chain verification (any legacy `verifyUpstreamCert: false` field in JSON MUST be ignored/rejected for community rules).

\- `Mirage` upstream `RemoteCertificateValidationCallback` builds a standard system `X509Chain` and \*\*explicitly rejects any certificate chaining to `FragMirage Local Root CA`'s own thumbprint\*\* to prevent loopback self-trust exploits.



\### Gate 2: Enum-Locked `UpstreamCertPolicy` (No Arbitrary Cert Domains)

Free-form `allowedCertDomains` lists are forbidden in community rules (preventing attacker-owned Cloudflare Worker domain substitution). Rules may only select from two enum values:

\- \*\*`StrictTargetDomain` (Default)\*\*: Regardless of `sniOverride` (e.g., front domain or empty), the upstream server's X.509 SAN extension MUST match the client's original requested host (e.g., `store.steampowered.com` or `\*.github.com`).

\- \*\*`VendorSharedEdgeCert` (Empty-SNI CDN Mode Only)\*\*: Permitted ONLY when `sniOverride == ""` AND the rule binds to a verified CDN pool declaring a supported `CdnVendor`. `Daemon` validates SANs strictly against compiled-in vendor shared suffixes:

&#x20; - `Akamai`: `\*.akamaihd.net`, `\*.akamaized.net`, `\*.akamai.net`, `\*.edgesuite.net`

&#x20; - `Fastly`: `\*.ssl.fastly.net`, `\*.fastly.net`

&#x20; - `CloudFront`: `\*.cloudfront.net`

&#x20; - (`Cloudflare` requires `StrictTargetDomain` as Universal SSL binds customer SANs).



\### Gate 3: Compiled-In ASN Supernet Fence (`CdnVendorTrustBaseline`)

\- A `Mirage` rule using `VendorSharedEdgeCert` MUST NOT specify inline arbitrary unicast IPs; it MUST reference a dependency pool (`poolKey`).

\- Before `EdgeOpt` or `Mirage` dials any IP from a pool claiming `vendor: X`, `Daemon` verifies the IP falls strictly within \*\*compiled-in official BGP/ASN supernets\*\* in `CdnVendorTrustBaseline` (Cloudflare AS13335, Fastly AS54113, Akamai AS20940/AS16625, CloudFront AS16509). Any out-of-fence IP in `seedIps`, `cidrs`, or DNS results is dropped and logged as a security violation.



\### Gate 4: ECDSA P-256 Index Signature \& Action Restrictions

\- `Daemon` embeds the public key (`ECDsa` NIST P-256) for `DestoryG/FragMirage-Community-Rules`.

\- `dist/index.json` MUST pass `dist/index.sig` ECDSA signature verification before parsing; every downloaded `pool` and `rule` file MUST match its SHA-256 digest in `index.json`.

\- For `Mirage` `redirect302` actions, target redirect hosts MUST match compiled-in trusted CDN suffixes (`.alikunlun.com`, `.akamaihd.net`, `.steamserver.net`, `.steamstatic.com`, `.cdn.ubi.com`, `.xboxlive.com`, `.epicgames.com`).

\- `staticRespond` in community rules is restricted to `application/json` or `text/plain` (max 4 KB); `text/html` and `application/javascript` are blocked.



\---



\## 3. Self-Contained Workshop Transport (Zero Built-in Pool Dependency)

Because `FragMirage` starts with zero pre-installed CDN pools, `WorkshopClient` inside `Daemon` uses an independent transport pipeline:

1\. \*\*Mirror Endpoints (Happy Eyeballs Racing)\*\*:

&#x20;  - Primary 1: `https://cdn.jsdelivr.net/gh/DestoryG/FragMirage-Community-Rules`

&#x20;  - Primary 2: `https://fastly.jsdelivr.net/gh/DestoryG/FragMirage-Community-Rules`

&#x20;  - Primary 3: `https://testingcf.jsdelivr.net/gh/DestoryG/FragMirage-Community-Rules`

&#x20;  - Fallback 4: `https://raw.githubusercontent.com/DestoryG/FragMirage-Community-Rules`

2\. \*\*Bootstrap Resolution \& DPI Bypass\*\*:

&#x20;  - Resolves mirror hostnames via `BootstrappedDohClient` (`CleanPool`), backed by a minimal internal emergency IP map (`cdn.jsdelivr.net` -> `104.16.85.20, 104.16.86.20`; `fastly.jsdelivr.net` \& `raw.githubusercontent.com` -> `151.101.1.229, 185.199.108.133`) if DoH is unreachable.

&#x20;  - Wraps sockets via `DaemonSocketFactory` (`SelfPortRegistry`) + `TlsFragmentingStream` (multi-chunk TLS Record split) so Workshop requests bypass SNI blocking out-of-the-box.

3\. \*\*Cache-Tear Immunity (`@main` Index + `@commitSha` Blobs)\*\*:

&#x20;  - Fetch `.../FragMirage-Community-Rules@main/dist/index.json` and `index.sig` (with `Cache-Control: no-cache`).

&#x20;  - Verify ECDSA signature -> extract `commitSha` from `index.json`.

&#x20;  - Fetch all individual `pools/{id}.json` and `rules/{id}.json` using immutable URLs: `.../FragMirage-Community-Rules@{commitSha}/...` (raw GitHub fallback uses `/{commitSha}/...`).



\---



\## 4. Dependency Graph \& Reference-Counted Lifecycle

1\. \*\*Install / Update Transaction (`RuleId` or `PackId`)\*\*:

&#x20;  - Inspect `dependencies.pools` and `dependencies.geosites` from `index.json`.

&#x20;  - Download any missing or SHA-256-outdated `pools/{poolKey}.json` into `ProgramData\\FragMirage\\workshop\\pools\\`, run `CdnVendorTrustBaseline` validation, and register/reload the pool in `IEdgeOptimizer`.

&#x20;  - Download `rules/{ruleId}.json` into `ProgramData\\FragMirage\\rules\\workshop\\`, verify SHA-256, trigger async `EdgeOpt` warm-up if a new pool was added, and atomically swap `RuleSnapshot`.

&#x20;  - User local customizations (`enabled`, `lockedStrategy` from AutoTuner) remain in `ProgramData\\FragMirage\\rules\\user\\` and override workshop defaults by `id` across updates.

2\. \*\*Uninstall Garbage Collection\*\*:

&#x20;  - Removing a workshop rule decrements reference counts on its `pools`. Pools with `RefCount == 0` (and not manually pinned by user rules) are unloaded from `IEdgeOptimizer` and deleted from disk.

