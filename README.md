<div align="center">

# CacheKey-Mapper

**Profiles a web cache empirically: which inputs are part of the cache key, the real TTL, and which paths are cached — with isolated, cache-busted probes.**

[![build](https://github.com/BegdeBekir/CacheKey-Mapper/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/CacheKey-Mapper/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/CacheKey-Mapper?label=release&color=orange)](https://github.com/BegdeBekir/CacheKey-Mapper/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

CacheKey Mapper answers one question about a cached endpoint: **what does the cache use as its key?** It tests
each input separately — every query parameter, an unknown parameter, the whole query string, path case, a trailing
slash, the port in `Host`, and request headers such as `Accept-Encoding`, `Accept-Language`, `Origin`, `User-Agent`
and `Cookie` — and reports each one as **KEYED**, **UNKEYED** or **UNKNOWN**. It also measures the effective
**TTL** and checks which **sibling paths** (static extensions, delimiters) are cached. The result is a documented
**key profile** per endpoint.

Every probe carries its **own cache-buster**, which CacheKey Mapper first proves is part of the key. The entries real
users receive are never written with probe values; when no buster isolates the probes, the endpoint is not profiled.

## Features

- **One row per key dimension**: query parameters, unknown parameter, whole query string, path case, trailing slash, Host port and a configurable list of headers — **KEYED / UNKEYED / UNKNOWN**, with the requests that prove it.
- **Proof protocol per dimension**: prime an isolated entry with value A, confirm it is stored, ask with value B (HIT ⇒ unkeyed), and after a MISS re-check that A is still cached (so an expired entry is never mistaken for a keyed input).
- **Validated cache-buster**: query parameter, cookie or path parameter — whichever the cache really keys on; if none does, profiling stops instead of touching real entries.
- **Cache-state oracle** from `X-Cache`, `CF-Cache-Status`, RFC 9211 `Cache-Status`, `X-Cache-Hits`, `Age` and others; for caches without headers a dynamic-body or timing fallback, marked **LOW** confidence.
- **TTL**: declared `s-maxage` / `max-age` plus re-requests after configurable waits, reported as bounds (e.g. "30–120 s").
- **Cacheable sibling paths**: `/<x>.css`, `/<x>.js`, `/<x>.png`, `;<x>.css`, `%2f<x>.css`, noting when they serve the endpoint's own content.
- **Medium issue only when an UNKEYED input is also reflected in the cached body** (no payloads); an Info issue carries the full profile. Results table with evidence, HTML / Markdown export, saved in the project.

## Compared with similar extensions

Param Miner, Web Cache Deception Scanner and the cache-poisoning scanners **hunt for exploitable inputs**: they guess unkeyed headers and parameters and report the ones that poison a response. None of them produces a **documented cache-key profile**:

- CacheKey Mapper reports **every** dimension — keyed and unkeyed — so you know what the cache keys on (query parameters, whole query string, path case, trailing slash, Host port, headers), not only what happens to be exploitable.
- It **measures the TTL** and lists **which sibling paths are cached**, as profile rows rather than exploit attempts.
- It **validates its cache-buster first** and refuses to profile when none isolates the probes, and it re-checks every MISS so expiry is never reported as a keyed input.
- It sends **no poisoning payloads**: the only issue it raises is an unkeyed input that is reflected in the cached body.

## How it works

1. **Baseline** — the request is sent as-is (conditional and `Cache-Control` request headers removed).
2. **Cache-buster** — a random query parameter, then a cookie, then a path parameter: a buster is accepted only when the same value is a MISS then a HIT and a new value is a MISS again.
3. **Dimensions** — for each input, with a fresh buster: A (prime) → A (must be HIT) → B → A (re-check after a MISS).

| Result | Meaning |
|---|---|
| **KEYED** | B missed while A was still cached: the input is part of the key. |
| **UNKEYED** | B was served A's stored copy: the cache ignores the input. |
| **UNKEYED + REFLECTED** | As above, and A's value is visible in the copy served for B (Medium issue). |
| **UNKNOWN** | The entry could not be stored or the oracle could not tell. |

4. **TTL** and **sibling paths**, then a **profile summary** row: keyed / unkeyed / undetermined inputs, TTL, oracle and confidence.

## Installation

### Prebuilt JAR (recommended)

1. Download **`CacheKey-Mapper.jar`** from the [latest release](https://github.com/BegdeBekir/CacheKey-Mapper/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **CacheKey Mapper** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Browse the target through Burp so the cached page appears in Proxy history.
2. Right-click a **GET** request → **CacheKey-Mapper: profile this endpoint**.
3. Read the rows for that URL in the **CacheKey Mapper** tab: one per dimension, the TTL, sibling paths and the **Profile summary**. Yellow = unkeyed, red = unkeyed and reflected.
4. Open a row's evidence tabs (A1 prime, A2 repeat, B probe, A3 re-check) to see the cache headers behind the verdict; export the table as HTML or Markdown for the report.

## Settings

- **Headers to test** — comma-separated request headers tested as dimensions (default `Accept-Encoding, Accept-Language, Origin, User-Agent, Cookie`).
- **TTL re-check after (seconds)** — waits after priming at which the entry is requested again (default `5, 30, 120`; blank = report only the declared max-age).
- **Test sibling paths** — static-extension and delimiter variants of the path.
- **Delay between requests (ms)** and **Request budget per endpoint** (default 200) — a profile stops cleanly when the budget is reached; **Stop running profiles** ends them at the next request.
- **Only profile in-scope URLs** (default on), **Report profiles as Burp issues**.

Burp scanner issues need Burp Suite Professional; profiling, the results table and reports work in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

- Unkeyed input reflected in a cached response (Medium) — an input outside the cache key whose value appears in the stored copy served to other requests.
- Web cache key profile (Information) — the measured key profile of a cached endpoint.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| CacheKey Mapper tab and context-menu actions | ✅ | ✅ |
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
compiles, runs the self-tests and writes `build/CacheKey-Mapper.jar`.

```bash
git clone https://github.com/BegdeBekir/CacheKey-Mapper.git
cd CacheKey-Mapper
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/CacheKey-Mapper.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.cachekeymapper` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/CacheKey-Mapper/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/cachekeymapper/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| **CacheKey-Mapper** (this one) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
