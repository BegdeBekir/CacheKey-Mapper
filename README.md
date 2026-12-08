<div align="center">

# CachePoison-Probe

**Web cache poisoning and web cache deception tester with safe cache-busting and clean-request confirmation.**

[![build](https://github.com/BegdeBekir/CachePoison-Probe/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/CachePoison-Probe/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/CachePoison-Probe?label=release&color=orange)](https://github.com/BegdeBekir/CachePoison-Probe/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

CachePoison Probe finds **unkeyed inputs** (headers and parameters) that change cached responses — web cache
poisoning — and **path confusion** that makes caches store private, authenticated pages — web cache deception. Every test uses a
unique cache buster and is confirmed with a **clean request**, so only real cache poisoning is reported.

## Features

- **Cache signal detection**: `Age`, `X-Cache`, `CF-Cache-Status`, `X-Cache-Hits`, `Via`, `Cache-Control`, `X-Served-By` … and hit/miss parsing.
- **16 unkeyed headers**: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Original-URL`, `X-Host`, `X-Forwarded-Port`, `Forwarded` …
- **Unkeyed parameters**: `utm_*`, `fbclid`, `gclid`, `cb`, `callback` style.
- **Poison → confirm** flow: cache buster `cpcb`, poisoned request sent twice, then a **clean request** must return the canary from the cache.
- **Web cache deception**: 11 path tricks (`/account/x.css`, `;.js`, `%2F..%2Fstatic`, `.avif`, encoded newline …) compared **authenticated vs anonymous**.
- Active scan (optionally only on responses that show cache headers) + context menu.
- **Cache-poisoned denial of service (CPDoS)** (new in 1.4): HTTP header oversize (a 20 KB header), meta characters, method-override headers and invalid `X-Forwarded-Port` / `X-Forwarded-Scheme`. If the origin answers with an error and a clean request for the same cache-busted URL gets that error back, the cache stored it — one issue per technique. Only cache-busted URLs are touched, so real users are never affected.
- **Fat GET & parameter cloaking** (new in 1.2): keyed query parameters are smuggled in the body of a GET or hidden in excluded parameters (`utm_content=x;lang=evil`) and a clean request confirms the cache served the injected value.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

Param Miner finds unkeyed inputs and Web Cache Deception Scanner covers deception. CachePoison Probe does both with a confirmation step:

- **Poison → clean-request confirmation** with a cache buster, so only real poisoning (served to another request) is reported.
- **Fat GET and parameter cloaking**, unkeyed headers and parameters.
- **Web cache deception** with 11 path tricks, compared authenticated vs anonymous.
- **Cache-poisoned denial of service (CPDoS)** with the same confirmation step.

## How it works

1. Add a random cache buster so the test has its own cache key.
2. Send the request with the unkeyed input set to a canary twice (to get it cached).
3. Send the *same URL without* the input. If the canary is in that clean response, the cache stored the poisoned page → confirmed.

## Installation

### Prebuilt JAR (recommended)

1. Download **`CachePoison-Probe.jar`** from the [latest release](https://github.com/BegdeBekir/CachePoison-Probe/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **CachePoison Probe** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

Right-click a request → **CachePoison Probe: test cache poisoning** / **test web cache deception** / **test cache-poisoned denial of service (CPDoS)**, or enable the active check.

## Settings

| Setting | Description |
|---|---|
| Active scan: only test responses that show cache headers | Default on — keeps scans fast |
| Include CPDoS in active scans | Default on |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Web cache poisoning via unkeyed header / parameter | High (Certain) |
| Web cache deception (*path*) | High |
| Possible web cache deception | Medium |
| Unkeyed header candidate reflected | Low |
| Web cache poisoning via fat GET / parameter cloaking | High |
| Cache-poisoned denial of service (*technique*) | Medium (Certain) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| CachePoison Probe tab and context-menu actions | ✅ | ✅ |
| Active scan check (cache poisoning, deception and CPDoS with clean-request confirmation) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/CachePoison-Probe.jar`.

```bash
git clone https://github.com/BegdeBekir/CachePoison-Probe.git
cd CachePoison-Probe
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/CachePoison-Probe.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.cachepoison` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/CachePoison-Probe/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/cachepoison/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| **CachePoison-Probe** (this one) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
