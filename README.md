<div align="center">

<img src="web/public/logo.svg" width="72" alt="Pingora Proxy Manager logo">

# Pingora Proxy Manager

**A reverse proxy you manage from a panel, a CLI, an MCP server, or an AI assistant — one Rust binary, one container, one data volume.**

[![License: MIT](https://img.shields.io/badge/license-MIT-orange.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.100-orange.svg)](https://www.rust-lang.org)
[![Pingora](https://img.shields.io/badge/Pingora-0.9-orange.svg)](https://github.com/cloudflare/pingora)
[![Docker](https://img.shields.io/badge/Docker-single%20image-orange.svg)](Dockerfile)
[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-orange.svg)](https://hello963world.github.io/pingora-proxy-manager/)

[Documentation](https://hello963world.github.io/pingora-proxy-manager/) ·
[Quick start](#-quick-start) ·
[Features](#-features) ·
[Architecture](#️-architecture) ·
[CLI and MCP](#️-cli-and-mcp) ·
[Configuration](#️-configuration)

<br>

<img src="docs/assets/screenshots/dashboard.png" alt="Pingora Proxy Manager dashboard — live resource gauges, traffic chart, security score and DDoS status in the self-hosted reverse proxy panel" width="920">

<br>
<br>

</div>

**Pingora Proxy Manager** is a self-hosted **reverse proxy** and TLS
manager built on [Pingora](https://github.com/cloudflare/pingora),
Cloudflare's Rust proxy framework. It routes domains to your services
with **load balancing**, **GeoIP country routing**, automatic
**Let's Encrypt** certificates, a **native HTTP cache**, **DDoS
protection**, full **Cloudflare** DNS, cache and Origin CA control,
guided **checklists** for security, performance, DNS and more, an
in-panel **AI assistant**, and a **CLI** plus **MCP server** — managed
from a web panel, with no config files to write or reload.

Routes and certificates live in an in-memory snapshot that is swapped
atomically, so changes apply instantly with no restart and no dropped
connections. Everything ships as a single binary in a single Docker
container: Pingora data plane (80/443), axum admin API and React panel
(81), SQLite state in one `/data` volume.

<br>

<p align="center"><sub><b>Built with</b></sub></p>

<table align="center">
  <tr>
    <td align="center"><a href="https://www.rust-lang.org"><img src="docs/assets/icons/rust.svg" alt="Rust" width="36" height="36"></a><br><sub><b>Rust</b></sub></td>
    <td align="center"><a href="https://github.com/cloudflare/pingora"><img src="docs/assets/icons/cloudflare.svg" alt="Cloudflare Pingora" width="36" height="36"></a><br><sub><b>Pingora</b></sub></td>
    <td align="center"><a href="https://react.dev"><img src="docs/assets/icons/react.svg" alt="React" width="36" height="36"></a><br><sub><b>React</b></sub></td>
    <td align="center"><a href="https://www.typescriptlang.org"><img src="docs/assets/icons/typescript.svg" alt="TypeScript" width="36" height="36"></a><br><sub><b>TypeScript</b></sub></td>
    <td align="center"><a href="https://tailwindcss.com"><img src="docs/assets/icons/tailwindcss.svg" alt="Tailwind CSS" width="36" height="36"></a><br><sub><b>Tailwind CSS</b></sub></td>
    <td align="center"><a href="https://vite.dev"><img src="docs/assets/icons/vite.svg" alt="Vite" width="36" height="36"></a><br><sub><b>Vite</b></sub></td>
    <td align="center"><a href="https://www.sqlite.org"><img src="docs/assets/icons/sqlite.svg" alt="SQLite" width="36" height="36"></a><br><sub><b>SQLite</b></sub></td>
    <td align="center"><a href="https://www.docker.com"><img src="docs/assets/icons/docker.svg" alt="Docker" width="36" height="36"></a><br><sub><b>Docker</b></sub></td>
  </tr>
</table>

<br>

## ✨ Features

Reverse proxying, load balancing, GeoIP routing, automatic HTTPS, a
native cache, Cloudflare control and an AI assistant — in one
self-hosted panel:

<br>

| Area | What you get |
|---|---|
| 🧭 **Proxy** | Proxy, redirection and 404 hosts; TCP and UDP streams; per-path locations; WebSocket; TLS passthrough with SNI routing; request mirroring; Force SSL and HSTS per host; common-exploit blocking plus an opt-in strict scanner block (*.php*/*.asp*/*.cgi*/wp-* → 403); per-host Brotli/gzip/zstd upstream compression and cache headers; optional per-host branding (static files + HTML title/icon rewriting); branded error pages for 19 status codes (English/Persian, suppressed behind the Cloudflare CDN where Cloudflare serves its own) |
| ⚖️ **Load balancing** | Multiple weighted upstreams per host — round-robin, weighted, least-connections, IP-hash, ketama consistent hashing, Random, FNVHash with a configurable key — with active health probes, passive failure ejection, sticky sessions, per-member drain, a circuit breaker, DNS service discovery and failover |
| 🌍 **Geo routing** | Country → upstream rules per host, plus geo allow/block, backed by a GeoIP database that downloads and refreshes itself; a GeoDNS page shows every rule and the database status |
| 🗄️ **Native cache** | Pingora's own `pingora-cache` per host (opt-in): `Vary` variants, range-from-cache, negative caching, predictor, admission policy, per-host caps, file-backed storage, background revalidation, purge by host/URL/pattern/tag, per-host metrics |
| 🔀 **Protocols** | Upstream HTTP/2 and h2c, gRPC and a gRPC-Web bridge, WebSocket with transport-level ping, the full `PeerOptions` surface, SNI override, Happy Eyeballs ordering, PROXY protocol in and out |
| 🔐 **TLS** | Let's Encrypt via built-in ACME (HTTP-01 and DNS-01 via Cloudflare, including wildcards; queued issuance, automatic renewal) with one-click SSL per proxy host — the certificate attaches and Force SSL applies only after successful issuance, so a pending/failed issuance never takes the site down; OCSP stapling; per-host ALPN, min/max TLS, ciphers and curves; custom certificate upload (server, client and CA certificates); upstream mTLS and downstream client-certificate verification per host; Cloudflare Origin CA certificates issued and installed from the panel; per-SNI certificate store |
| 🖥️ **Panel domain** | Give the panel its own domain and it provisions the proxy host, certificate and HTTPS redirect itself |
| ☁️ **Cloudflare** | DNS record management, zone settings (SSL mode, TLS, cache, speed), cache purge and cache settings, Origin CA — without opening the Cloudflare dashboard |
| 🛡️ **DDoS & bot protection** | Pre-TLS connection filtering, per-IP and per-host rate limiting with burst allowance, connection caps, automatic bans and sound alerts, IP whitelist; optional datacenter-IP bot challenge (proof-of-work plus puzzle) with verified Google/Bing/Cloudflare bot allowlist; custom WAF rules |
| 🧩 **Manipulation & auth** | Custom request/response headers, Host override, rewrite and strip-prefix, per-path redirects, CORS, fail-closed forward-auth, access lists (IP allow/deny + Basic Auth) |
| ✅ **Checklists** | 10 guided checklists — security, performance, SSL, DNS health, availability, Cloudflare, new-domain onboarding, panel hygiene, backup, incident response — 66 items evaluated against live state, with one-click fixes |
| 🤖 **AI assistant** | In-panel chat with 9 built-in providers (OpenAI, Anthropic, Gemini, NVIDIA NIM, OpenRouter, DeepSeek, Groq, xAI, Mistral) plus custom endpoints; **93 tools** covering the whole panel — including notifications — that read live state and propose changes that apply only after you confirm in chat; navigates the panel on request, archives every conversation, prompt-injection defenses fence tool data as untrusted; engineering advice with prioritized recommendations and ready-made reports; file attachments in chat (images and text, size/type limited and re-validated server-side); two definable models per provider — a fast vision model that turns images into structured findings and a stronger analysis model that reasons over them, with transparent fallback |
| 📊 **Observability** | Dashboard with live resource gauges and traffic chart; monitoring (host/container CPU, memory, disk, network) with 1-minute to 1-week ranges; request-log monitor with filters, retention and a manual clear-logs button; admin-gated Prometheus metrics at `GET /api/metrics`; request IDs, timing headers and latency histograms; performance test page (latency percentiles, TTFB, history); audit log; notifications with sound; optional telemetry and Sentry |
| 🔒 **Security** | 30 live security checks with remediation; TOTP two-factor authentication with recovery codes and OTP step-up for sensitive operations; AES-256-GCM encryption at rest with per-message HMAC integrity; CSP and security headers; SSRF guard on upstreams; optional secret panel path with decoy redirect; role-based users with a protected panel owner |
| 💾 **Backup & restore** | Internal checksummed backup/restore with staged boot-time apply and a rollback copy; all state in one `/data` volume |
| 🔌 **Interfaces** | Web panel (English/Persian RTL, light/dark) fully optimized for mobile with the dark/light toggle in the mobile header — card layouts instead of squeezed tables, no horizontal scrolling, large touch targets; gentle interface sounds for success, warning, error and incomplete forms with on/off and volume settings; form errors scroll to and highlight the first problem field with a plain-language fix guide and a real example; `ppm` CLI, MCP server with **94 tools**, REST API |

<br>

<table>
  <tr>
    <td><img src="docs/assets/screenshots/monitoring.png" alt="Pingora Proxy Manager monitoring page — live host and container CPU, memory, disk and network charts"></td>
    <td><img src="docs/assets/screenshots/security-checks.png" alt="Pingora Proxy Manager security checks page — 30 live security checks with pass, warning and fail status"></td>
  </tr>
  <tr>
    <td align="center"><sub>Monitoring — host and container resources, live</sub></td>
    <td align="center"><sub>Security checks — 30 checks, evaluated live</sub></td>
  </tr>
</table>

<br>

<div align="center">

<img src="docs/assets/screenshots/checklists.png" alt="Pingora Proxy Manager checklists page — guided security, performance, SSL, DNS and onboarding checklists evaluated against live state with one-click fixes" width="920">

<br>
<sub>Checklists — 10 categories, 66 items, evaluated live with one-click fixes</sub>

</div>

<br>

## 🏗️ Architecture

```mermaid
flowchart LR
    client["Clients"] -->|"HTTP / HTTPS"| dp["Pingora data plane<br/>routes · TLS · load balancing · cache<br/>geo routing · DDoS · bot gate · error pages"]
    dp --> up["Your services"]
    dp -.->|"panel domain"| api
    subgraph bin["Single binary / container"]
        dp
        api["axum admin API + React panel<br/>port 81"]
        db[("SQLite<br/>/data")]
        api --- db
        api -->|"atomic snapshot swap"| dp
    end
    panel["Web panel"] --> api
    cli["ppm CLI"] --> api
    mcp["MCP clients"] --> api
    ai["AI assistant"] --> api
    api -->|"DNS · settings · cache · Origin CA"| cf["Cloudflare API"]
    api -->|"HTTP-01 · DNS-01"| le["Let's Encrypt"]
```

The control plane writes state to SQLite and publishes a new snapshot;
the data plane picks it up within seconds. Certificate files, the ACME
account, the GeoIP database and the encryption key also live under
`/data` — back up that one volume and you have backed up the whole
installation.

## 🚀 Quick start

One command. Requirements: Docker with the Compose plugin and `curl`
(`git` is only needed because the installer clones the repository; it is
not needed for the prebuilt-image path below). The installer clones the
repository, builds the panel and the image, starts the container with a
named data volume, and waits for the panel to answer:

```bash
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Set `PPM_ACME_EMAIL` in the same command to enable Let's Encrypt
issuance from the first boot:

```bash
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh \
  | PPM_ACME_EMAIL=you@example.com sh
```

<br>

Prefer not to compile anything? Prebuilt images for **linux/amd64** and
**linux/arm64** (Raspberry Pi, ARM servers) are in
[`releases/`](releases/) in this repository, each split in two parts
with SHA-256 sums and join instructions in
[`releases/README.md`](releases/README.md): download the two parts for
your architecture, join them, `docker load` the tarball, and run it
with the `docker run` command below — no git, no Node, no Rust build.
(Prebuilt tarballs are the 0.2.4 release.)

Prefer building from source by hand? The image contains only the Rust
binary plus the prebuilt panel, so build the frontend first:

```bash
git clone https://github.com/hello963world/pingora-proxy-manager.git
cd pingora-proxy-manager
cd web && npm ci && npm run build && cd ..
docker build -t pingora-proxy-manager:0.2.4 .
docker compose up -d
```

<br>

The admin panel is bound to localhost only. Open `http://127.0.0.1:81`
(on a remote server, tunnel first: `ssh -L 81:127.0.0.1:81 <server>`),
create the first administrator account, then:

1. Point a domain's DNS at the server.
2. Add a proxy host for it in the panel.
3. Attach a Let's Encrypt certificate — issuance and renewal are
   automatic once `PPM_ACME_EMAIL` is set
   (see [Configuration](#️-configuration)).
4. Optionally set a **panel domain** in Settings so the panel itself
   is served over HTTPS.

<br>

Plain `docker run` works too, with either the prebuilt or a locally built image:

```bash
docker build -t pingora-proxy-manager:0.2.4 .
docker run -d --name pingora-proxy-manager --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.2.4
```

## ⌨️ CLI and MCP

The `ppm` CLI covers hosts, certificates, users, settings, logs,
Cloudflare, DDoS, GeoIP, checklists, performance tests, security
checks, bot protection and cache operations from the terminal
(GeoDNS and the load-balancer/geo-rule editors are panel/API-only;
host fields can still ride in `--data` JSON). Destructive commands
ask for confirmation on a TTY and require `--yes` in scripts;
password and token prompts do not echo, and `--json` output redacts
session tokens:

```bash
cd cli && cargo build --release        # binary: target/release/ppm

ppm login --email you@example.com      # full 2FA flow supported
ppm dashboard
ppm proxy-hosts create --domain app.example.com \
  --scheme http --host 127.0.0.1 --port 3000 --ssl-forced --websocket
ppm proxy-hosts list
ppm proxy-hosts ssl 4                  # one-click Let's Encrypt (attaches after issuance)
ppm cloudflare zones   # find the zone ID first
ppm cloudflare dns list --zone <zone-id>
ppm logs requests --status 5xx
ppm step-up                            # OTP confirmation for sensitive operations
ppm --json system                      # machine-readable output everywhere
```

`ppm mcp` starts an MCP server over stdio with **94 tools** — hosts,
certificates, Cloudflare, logs, settings, checklists, performance and
security operations — so an MCP client can operate the panel directly.
Tools carry MCP annotations (`readOnlyHint`/`destructiveHint`);
destructive tools (deletes, private-key download, Cloudflare
connect/disconnect/purge, user administration, settings changes,
first-admin setup, …) require an explicit `"confirm": true` argument,
`ppm mcp --read-only` exposes only the read-only tools, and
first-admin setup over MCP is disabled unless the operator sets
`PPM_MCP_ALLOW_SETUP=1` (its session token is redacted from the
result). The server refuses to start without a panel token unless
setup is explicitly allowed:

```json
{
  "mcpServers": {
    "pingora-proxy-manager": {
      "command": "ppm",
      "args": ["mcp"],
      "env": { "PPM_URL": "http://127.0.0.1:81", "PPM_TOKEN": "<token>" }
    }
  }
}
```

## 🧭 Proxying, routing and per-host polish

| Capability | Details |
|---|---|
| 🌐 **Hosts** | Proxy, redirection and 404 hosts; per-path locations with their own upstreams; a panel domain that provisions its own proxy host, certificate and HTTPS redirect |
| 🔌 **Streams** | TCP streams and **UDP streams** (per-client session sockets, idle expiry, session caps; TCP and UDP may share an incoming port), with optional stream TLS termination and origination |
| 🕶️ **TLS passthrough** | SNI-based routing forwards the encrypted stream untouched — no termination, the backend keeps its own certificate |
| 🪞 **Request mirroring** | A copy of live traffic can be mirrored to a shadow upstream for testing, without affecting the real response |
| 🗜️ **Compression** | Per-host Brotli/gzip/**zstd** upstream compression (`compression_enabled`, default on) per `Accept-Encoding` — never `text/event-stream`, Range, HEAD, `no-transform`, already-encoded bodies, or credentialed traffic (Authorization/Cookie/Set-Cookie/private/no-store, as a BREACH guard); body digests are stripped |
| 🏷️ **Cache headers** | `cache_headers_enabled` (default on) injects headers only when the upstream sent none — a one-year `immutable` policy only for filenames that really carry a content hash, `no-cache` for HTML, never under `/api/` or on Cookie/Authorization/Set-Cookie responses; an upstream `Cache-Control` is never overridden, and nothing is injected over upstream Expires/Pragma/Vary or on query-string responses |
| 🛑 **Exploit blocking** | Common-exploit blocking on every host, plus the opt-in strict scanner block below |
| 🎨 **Branding & error pages** | Optional per-host branding (below) and branded error pages for 19 status codes in English/Persian, suppressed behind the Cloudflare CDN where Cloudflare serves its own |
| 🔁 **Force SSL & HSTS** | Force SSL is exactly `ssl_forced`: attaching a certificate alone never redirects HTTP, and `force_ssl: false` in one-click SSL applies immediately. HSTS and security headers are configurable per host |

Upstream `X-Forwarded-For`/`X-Real-IP` always carry the bare client IP
(no port, no IPv6 brackets).

Two opt-in per-host switches default off:

- 🕵️ `exploit_block_strict` — scanner probes (`*.php*`, `*.asp*`,
  `*.cgi*`, `wp-*`, xmlrpc/phpMyAdmin/.env-style paths) get 403 before
  the upstream. Enable it only on hosts that do not run PHP/WordPress
  applications.
- 🎨 `branding_enabled` — serves `/logo.svg`, `/favicon.ico`,
  `/apple-touch-icon.png`, `/site.webmanifest` and `/nastaro/*` from
  `<data>/branding/<host-id>/` (missing files fall through to the
  upstream), and rewrites HTML outside API/JMAP/auth paths: the
  configured `branding_title_from` → `branding_title_to` title,
  favicon/apple-touch-icon/manifest links to `/nastaro/...` (integrity
  dropped), and `/nastaro/branding.js` injected before `</body>`.
  Rewriting is bounded (2 MiB) and fail-safe: oversized or non-UTF-8
  HTML streams through untouched.

## ⚖️ Load balancing, health and failover

Every proxy host can carry multiple weighted upstream members, picked
by the algorithm you choose:

| Algorithm | Behaviour |
|---|---|
| 🔁 **Round-robin / weighted** | Even or weight-proportional rotation |
| 📉 **Least-connections** | Sends to the member with the fewest active connections |
| 📌 **IP-hash** | The same client IP lands on the same member |
| 🌀 **Ketama** | Consistent hashing (`lb_algorithm: "ketama"`, `pingora-ketama`): clients hash by IP onto a continuum of virtual points (160 per weight unit, member weights honored, capped at 100), so adding or removing a member remaps only that member's share of clients; ring points derive from the member's host:port, never its pool position, and the ring is cached per host |
| 🎲 **Random** | Uniform random member selection |
| 🔑 **FNVHash** | FNV hashing with a configurable key source |
| 🔎 **Service discovery** | Members can come from **DNS service discovery**, refreshed as records change |

Around the algorithms sits a full resilience layer:

- 🩺 **Active health checks** probe https upstreams for real — a
  BoringSSL TLS handshake (certificate chain + hostname verified unless
  `health_check.verify_tls` is turned off for self-signed origins;
  IP-literal hosts skip only the name check, mirroring the data plane)
  and an HTTP `GET` whose status must match `expected_status` (0 = any
  below 500) and whose body must contain `expected_body` when set
  (de-chunked, bounded read). `health_check.timeout_seconds` (default
  3) bounds connect, handshake and response; `healthy_threshold` /
  `unhealthy_threshold` (defaults 1/2) count consecutive probe
  successes/failures; `health_check.port` overrides the probe port
  (0 = member port).
- 💥 **Passive failover** — an upstream 5xx answer or read timeout
  counts toward ejection exactly like a connect failure:
  `lb_passive_max_fails` consecutive failures (default 1) eject the
  member for a backoff ladder (30s doubling to 5min, reset by any
  non-5xx response).
- ↩️ **Retry excludes the failed member** — connect-time failures
  retry the next candidate for any method (no request bytes were
  sent); a pre-response read timeout retries the next candidate only
  for idempotent methods with an intact retry buffer and nothing
  written downstream — non-idempotent requests are never replayed. A
  failed member is never re-selected within the request, and the
  attempt budget is the pool size capped at 3.
- 🚧 **Circuit breaker** — a member that keeps failing is cut off for a
  cooling period instead of absorbing request after request.
- 🍪 **Sticky sessions** (`lb_sticky_cookie`, opt-in per host, default
  off) — responses carry `Set-Cookie: PPM_STICKY=<FNV-1a hash of member
  host:port>; Path=/; HttpOnly; SameSite=Lax` (plus `Secure` on TLS),
  and requests bearing it return to that member while it is healthy and
  not drained; otherwise the algorithm picks and the cookie is
  re-issued.
- 🛑 **Per-member drain** (`upstreams[].drain`, panel toggle per
  member) — a drained member receives no new requests and is not a
  retry fallback, in-flight requests finish, and a pool with every
  member drained answers 503.

## 🗄️ Native HTTP cache

`http_cache_enabled` (default **off**, opt-in per host) enables
Pingora's **native HTTP cache** — the `pingora-cache` 0.9 `HttpCache`
state machine, the official sharded `lru::Manager<16>` eviction
manager, `CacheLock` stampede protection and the cacheability
`Predictor`. No hand-rolled store.

| Capability | Details |
|---|---|
| 🔐 **Safe by construction** | Only public GET/HEAD responses are stored — never Authorization/Cookie/conditional/If-Range requests, never Set-Cookie/`private`/`no-store`/`no-cache` responses or `Vary: *` |
| ⏳ **Freshness** | Upstream `s-maxage`/`max-age` capped by `http_cache_ttl_secs` (default 300), then `Expires` against `Date` (invalid/past means stale, never stored); static assets without explicit headers use that TTL; `stale-while-revalidate`/`stale-if-error` are honored by Pingora's `CacheMeta` |
| 🔀 **Real `Vary` variance** | Each named request header selects its own variant under one primary key (`VarianceBuilder`; Accept-Encoding is not an axis because bodies are stored identity and compressed per hit); a URL purge removes all variants |
| 📏 **Range-from-cache** | A `Range` request is cache-eligible; the full body is stored on a miss and `206`/`Content-Range` slices are served from cache, never re-compressed |
| 🔮 **Predictor** | Keys whose origin answered uncacheable bypass lookup next time, counted as `predictor_bypasses` |
| 🚫 **Negative caching** | Opt-in (`http_cache_negative_enabled`, separate `http_cache_negative_ttl_secs`) for 404/410/405/414/501 per RFC 9111 |
| 🔑 **Cache-key query stripping** | `http_cache_strip_query_params` (comma list with trailing-`*` prefix wildcards such as `utm_*`); the upstream request is untouched |
| 📦 **Per-host caps** | `http_cache_max_mb` / `http_cache_max_entries` (0 = unlimited): a host over its cap evicts its own oldest entries inside the eviction manager, never another host's |
| 🎟️ **Admission policy** | `http_cache_admission`: `always` / `min_uses_2` / `min_uses_3`, via `HttpCache::set_admission_policy` |
| 💽 **File-backed storage** | Optional `PPM_HTTP_CACHE_DIR=/data/http-cache`: one file per entry, atomic writes, same caps, entries (including variance and tags) survive restarts and the purge registry/LRU are rebuilt from disk at startup; unset keeps in-memory `MemCache` |
| ♻️ **Background revalidation** | Opt-in (`http_cache_background_revalidate`, `http_cache_swr_secs`): stale answers inside the SWR window are served immediately while Pingora refreshes the entry in a background subrequest (`ServerSession::Subrequest`) |
| 🧹 **Purge** | All, per-host, per-URL, by **pattern** (`POST /api/cache/purge-pattern`, glob over the path with `*`/`?`) and by **tag** (`POST /api/cache/purge-tag`, entries the origin marked with `Cache-Tag` / `Surrogate-Key`); host-scopable, exposed on the Cache page |
| ⚡ **HEAD & partial hits** | HEAD is served from the GET entry (same key; a HEAD miss never stores, so it cannot poison the entry); readers start on a body still being filled, on MemCache and on the file storage alike |
| 📈 **Visibility** | Responses carry `X-PPM-Cache: HIT\|MISS\|BYPASS\|STALE` (and `Age` on hits); per-host counters — hits/misses/stores/bypasses/range hits/predictor bypasses/negative and variance hits/admission deferred/background revalidations/evictions/HEAD and partial hits/hit ratio — in `GET /api/cache/stats`, on the Cache page, in Monitoring and in Prometheus |

Global cap `PPM_HTTP_CACHE_MAX_MB` (default 256, 0 disables), 8 MiB
per entry, LRU eviction. Cache meta headers are encoded with
**pingora-header-serde** through `CacheMeta::serialize`. Admin API:
`GET /api/cache/stats`, `POST /api/cache/purge`,
`POST /api/cache/purge-url`, `POST /api/cache/purge-pattern`,
`POST /api/cache/purge-tag`, `POST /api/proxy-hosts/{id}/cache/purge`.
The panel has an independent **Cache** page with live stats,
backend/predictor/range/persistence rows, per-host opt-in/TTL and
counters, and every purge control.

## 🔀 Protocols and upstream connections

| Capability | Details |
|---|---|
| 🚄 **HTTP/2 & h2c** | Upstream HTTP/2 per host (`upstream_http2`: ALPN `h2` on TLS origins, **h2c** prior-knowledge on plaintext; WebSocket handshakes stay HTTP/1.1), per-host downstream HTTP/2 via ALPN, and downstream H2 options |
| 📡 **gRPC** | `upstream_grpc` implies upstream h2; `application/grpc` trailers such as `grpc-status` pass through, and the HTTP cache plus body compression bypass gRPC requests |
| 🌉 **gRPC-Web** | A gRPC-Web bridge lets browser clients reach gRPC backends through the proxy |
| 🔌 **WebSocket** | Handshakes pass through with a configurable timeout and transport-level ping keepalive |
| 🎛️ **PeerOptions** | The full `PeerOptions` surface is exposed per host, with per-host pool tuning: `upstream_connect_timeout_secs`, `upstream_read_timeout_secs`, `upstream_idle_timeout_secs`, `upstream_tcp_keepalive_secs`, `upstream_pool_size` (0 = built-in default) |
| 🏷️ **SNI override & upstream CA** | Per-host SNI override and per-host upstream CA for private-PKI origins |
| 🏁 **Happy Eyeballs** | Address-family racing/ordering for upstream connects, with configurable DNS TTL |
| 🧭 **PROXY protocol** | Inbound on the TLS listener from trusted CIDRs only, and outbound v1/v2 toward upstreams that expect the real client address |

## 🔐 TLS and certificates

- 🎫 **Let's Encrypt built in** — ACME **HTTP-01** and **DNS-01 via
  Cloudflare**, including **wildcard** certificates; queued issuance
  and automatic renewal. One-click SSL per proxy host attaches the
  certificate — and applies Force SSL — only after successful
  issuance, so a pending or failed issuance never takes the site down.
- 📎 **OCSP stapling** — stapled responses, fail-open so an OCSP outage
  never breaks handshakes.
- 🎚️ **Per-host TLS shaping** — ALPN, minimum/maximum TLS version,
  cipher suites and curves per host; HSTS and security headers per
  host.
- 📤 **Custom certificates** — upload server, client and CA
  certificates; a CA certificate may be uploaded without its private
  key, and clientAuth-only certificates may be stored for mTLS;
  neither can be attached as a server certificate (readiness still
  requires serverAuth). Certificates live in a per-SNI store.
- 🤝 **Upstream mTLS** per host (`upstream_mtls_enabled` +
  `upstream_client_cert_id`) — the selected stored certificate is
  presented as the client certificate on TLS connections to the origin
  (`HttpPeer::client_cert_key`, cached by file mtime); a plaintext
  candidate or an unloadable certificate fails the request, never a
  silent fallback to no client certificate. When the stored client PEM
  carries its issuing chain, those CA certificates also anchor upstream
  server verification for the host (the usual private-PKI shape; a
  leaf-only PEM keeps the system roots), and for IP-literal upstreams
  the name check is skipped while chain verification stays on.
- 🪪 **Downstream client-certificate verification** per host
  (`client_cert_verify_enabled` + `client_cert_ca_id`) — connections
  whose SNI matches the host must present a certificate chaining to
  the selected CA (`SSL_VERIFY_PEER | FAIL_IF_NO_PEER_CERT` with a
  per-connection CA store set in the certificate callback; other hosts
  never request a certificate), and `request_filter` fail-closes
  anything the handshake could not cover (plain HTTP, resumed
  sessions). The verified subject is written to the access log
  (`client_cert=CN=...`).
- ☁️ **Cloudflare Origin CA** — certificates issued and installed from
  the panel, alongside full Cloudflare DNS, zone settings and cache
  control.

## 🛡️ Connection hardening and protection

- 🚪 **Pre-TLS connection filter** (Pingora's `connection_filter`
  feature) drops IPs under an active DDoS ban after TCP accept, before
  the TLS handshake. Access-list rejection pre-TLS is conservative: an
  IP hard-failing every enabled host's access list is dropped, explicit
  deny rules only behind the opt-in `conn_filter_access_list_deny`
  setting, and the DDoS whitelist is always exempt so the operator
  cannot be locked out.
- ⏱️ **Downstream timeouts** in Settings: read (default 60s, Pingora's
  own; 0 disables), write and minimum send rate apply hot per session;
  the keepalive request limit and HTTP/2 idle timeout ride in
  `HttpServerOptions` and apply after a restart.
- 📐 **Per-host request size caps**: `max_request_body_bytes` refuses
  over-cap bodies with 413 (Content-Length pre-check, then a streaming
  count in `request_body_filter` for chunked bodies) and
  `max_request_header_bytes` refuses over-cap header blocks with 431;
  0 = unlimited.
- 🔢 **Downstream TCP connection caps**, global
  (`conn_max_connections`) and per-IP
  (`conn_max_connections_per_ip`), enforced in the filter at accept
  time with session-hook reconciliation (idle entries sweep after
  90s), plus **`pingora-limits`** rate limiting.
- 🌊 **DDoS & bot protection** — per-IP and per-host rate limiting with
  burst allowance, automatic bans with sound alerts, IP whitelist, and
  an optional datacenter-IP bot challenge (proof-of-work plus puzzle)
  with a verified Google/Bing/Cloudflare bot allowlist. Existing
  bot-challenge pass cookies are bound to the current challenge
  generation; visitors solve a fresh challenge when it rotates.
- 🧱 **Custom WAF rules** and **geo allow/block** per host, on top of
  access lists (IP allow/deny + Basic Auth).
- 🎧 **Listener tuning** — reuseport, TCP fastopen and DSCP marking.

## 🧩 Request manipulation and auth

Per host and per path, without touching your application:

| Capability | Details |
|---|---|
| 🏷️ **Custom headers** | Add, set or remove request and response headers |
| 🧭 **Host override** | Send a different `Host` upstream than the client asked for |
| ✂️ **Rewrite / strip-prefix** | Rewrite the path or strip a prefix before proxying |
| ↪️ **Per-path redirects** | Redirect specific paths to another location |
| 🌐 **CORS** | Cross-origin policy answered at the proxy |
| 🔑 **Forward-auth** | Delegate the auth decision to an external endpoint — **fail-closed**: if the auth service errors, the request is refused, never waved through |
| 🌍 **Geo rules** | Country-based routing, allow and block |

## 📊 Observability

- 📈 **Prometheus metrics** — `GET /api/metrics` (admin bearer token
  required, like every API call; `GET /api/metrics/summary` feeds the
  Monitoring card) serves hand-rendered text exposition: build info,
  uptime, host/certificate counts, HTTP-cache counters global and per
  host (`host` label), cache entries/bytes, data-plane requests by
  host and status class, a latency histogram, upstream/LB/connection
  metrics, `ppm_downstream_connections` and
  `ppm_pre_tls_rejected_total`. The exposition is rendered by hand
  instead of using the `prometheus` crate: the metric set is small and
  fixed and every counter already exists as an atomic, so a registry
  crate would add a dependency for string formatting.
- 🆔 **Request ID & timing** — every request carries a request ID, with
  timing headers and matching log fields, so a single request can be
  followed from client to upstream.
- 🖥️ **Monitoring** — host/container CPU, memory, disk and network
  with 1-minute to 1-week ranges; a dashboard with live resource
  gauges, a traffic chart, a security score and DDoS status; a
  performance test page with latency percentiles, TTFB and history.
- 📜 **Logs** — a request-log monitor with filters and retention
  (request/audit logs auto-prune by the retention settings), an audit
  log of every applied change, and a manual **clear logs** button on
  the Logs page (access + request logs; the audit log is never cleared
  and records the clear).
- 🔔 **Notifications** — panel notifications with sound, derived
  server-side from live state.
- 🛰️ **Telemetry & Sentry** — optional telemetry foundations on
  loopback and Sentry error reporting with a write-only DSN.

## 🤖 AI assistant

An in-panel assistant with **93 tools** covering the whole panel —
hosts, certificates, Cloudflare, cache, GeoIP, bot protection, DDoS,
performance, backup, operations, audit and panel logs, metrics, and
**notifications** (list/get/read/dismiss from the same server-side
derivation as the bell) — plus network-diagnostic tools
(`net_ping`/`net_dig`/`net_curl`, implemented in-process with the
upstream SSRF guard, timeouts and output caps; the image ships no
ping/dig/curl binaries).

- 🧠 **9 built-in providers** — OpenAI, Anthropic, Gemini, NVIDIA NIM,
  OpenRouter, DeepSeek, Groq, xAI, Mistral — plus custom endpoints.
- ✅ **Confirmation-gated writes** — every change is a proposal card
  inline in the conversation timeline (similar proposals grouped into
  one card with one decision, continuation replies below the card);
  nothing applies until you confirm, and every applied change is
  audited.
- 🛡️ **Prompt-injection defenses** fence tool data as untrusted.
- 🧭 **Panel navigation** on request, a paginated conversation archive
  with older-message loading, a wider 560px chat, a Stop button while
  a reply is generating, and a working bar that fills from real
  agent-loop events streamed over SSE (`POST /api/ai/chat/stream`:
  stage, provider token usage, tool executions).

## 💾 Backup, restore and operations

- 🗄️ **Internal backup/restore** — checksummed backups created and
  restored from the panel, with staged boot-time apply and a rollback
  copy kept if anything goes wrong.
- 📦 **One volume holds everything** — database, certificates, ACME
  account, GeoIP database and the encryption key live in `/data`
  (without `encryption.key`, encrypted chats and secrets cannot be
  recovered):

```bash
docker run --rm -v ppm-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/ppm-data.tgz -C /data .
```

- ⚙️ **Server tuning** — `ServerConf` from Settings/env: threads,
  work-stealing, max retries, global keepalive pool, grace period and
  graceful shutdown.
- 🔄 **Safe container replacement** — recreating the container is
  health-gated with the previous image kept, and the process can hand
  over gracefully via its listening socket + SIGQUIT; the database
  migrates itself on boot.

## ⚠️ Honest limits

- **No HTTP/3.** Pingora 0.9.1 has no HTTP/3 listener and `h3` remains
  0.0.x pre-1.0; `http3_enabled` logs this and HTTP/1.1 + HTTP/2 keep
  serving. HTTP/3 is not claimed anywhere.
- **Keepalive pool size is server-global**
  (`ServerConf::upstream_keepalive_pool_size`), not per-peer, so
  `upstream_pool_size` caps concurrent HTTP/2 streams per pooled
  connection (`PeerOptions::max_h2_streams`) and pooled-connection
  lifetime is governed by the idle timeout.
- **5xx failover applies to subsequent requests.** Pingora cannot
  retry once a response header exists, so a 5xx-answering member is
  ejected for the next requests rather than replaying the current one.
- **The request-header read keeps Pingora's built-in 60s HTTP/1.1
  timeout** — no hook runs before it in Pingora 0.9.1.

## ⚙️ Configuration

All configuration is environment variables; everything else is managed in
the panel and stored in `/data`.

| Variable | Default | Purpose |
|---|---|---|
| `PPM_DATA_DIR` | `/data` | Database, certificates, ACME account, GeoIP database |
| `PPM_ADMIN_ADDR` | `0.0.0.0:81` | Admin API and panel listen address |
| `PPM_HTTP_ADDR` | `0.0.0.0:80` | Plain-HTTP data plane (ACME challenge + redirects) |
| `PPM_HTTPS_ADDR` | `0.0.0.0:443` | HTTPS data plane |
| `PPM_WEB_DIR` | `/app/frontend` | Built panel frontend directory |
| `PPM_ACME_EMAIL` | — | Let's Encrypt account email; without it, ACME issuance is disabled |
| `PPM_ACME_STAGING` | — | `1` uses the Let's Encrypt staging directory |
| `PPM_ACME_DIRECTORY` | — | Explicit ACME directory URL (overrides staging) |
| `PPM_ACME_ROOT_CA` | — | PEM root CA to trust, for private ACME servers |
| `PPM_ENCRYPTION_KEY` | — | Base64 32-byte master key for encryption at rest; without it, a key file is generated in `/data` |
| `PPM_OWNER_EMAIL` | — | Email of the panel owner; that user becomes the owner, and administrators cannot delete or demote them |
| `PPM_PANEL_SECRET_PATH` | — | Forces the secret panel path (empty forces it off) — recovery override for the Settings value |
| `PPM_SETUP_TOKEN` | generated by `install.sh` | One-time token the first-admin setup form requires until the first administrator exists; the installer generates a random one and prints it once |

## 🔒 Security notes

- Keep port 81 off the public internet: bind it to localhost (the compose
  default) or put the panel behind its own HTTPS panel domain.
- Upstreams are SSRF-guarded: loopback, private and link-local targets
  are rejected unless you explicitly allow private upstreams in Settings.
- Secrets never leave the server: Cloudflare tokens and AI provider keys
  are stored server-side, encrypted at rest (AES-256-GCM, with
  HMAC-SHA256 integrity on assistant messages), and only ever shown
  masked.
- The AI assistant cannot change anything on its own — every write is a
  proposal you approve or reject in the chat, tool results are fenced as
  untrusted data against prompt injection, and every applied change
  lands in the audit log.
- Enable TOTP two-factor authentication for administrator accounts; it
  also activates OTP step-up confirmation for sensitive operations.
  Enabling TOTP requires the current password. The security checks page
  will keep reminding you until you do.
- Panel stealth (secret path, decoy redirect) and the datacenter bot
  challenge are configurable in Settings and off by default; the IP
  whitelist always bypasses them, so you cannot lock yourself out.
- The panel owner (`PPM_OWNER_EMAIL`) cannot be deleted or demoted by
  other administrators.
- A host referencing a deleted certificate or access list fails
  validation on update until the dangling reference is detached
  (proxying itself fails closed with 503 for a dangling access list).

## 📚 Documentation

Full documentation — installation, every panel page (including DDoS
protection, GeoDNS, checklists, security, the AI assistant, performance
and panel stealth), Cloudflare, CLI, MCP and the REST API, in English
and Persian:

**https://hello963world.github.io/pingora-proxy-manager/**

Design contract that lives in this repository: [ACME.md](ACME.md)
(certificate issuance and renewal).

## 🛠️ Development

```bash
cd server && source build-env.sh && cargo test   # server test suite
cd web && npm ci && npm run build                # panel frontend
cd cli && cargo build --release                  # ppm CLI + MCP server
./tests/integration.sh                           # end-to-end HTTP scenarios
```

## ☁️ Built on Pingora by Cloudflare

The data plane of this project is
**[Pingora](https://github.com/cloudflare/pingora)**, the Rust proxy
framework [Cloudflare](https://www.cloudflare.com) open-sourced after
running it at the edge of their own network. Every proxied request,
TLS handshake, load-balancing decision and geo-routing lookup in
Pingora Proxy Manager runs on Pingora — this project is the management
layer (panel, API, CLI, MCP, AI assistant) around it.

- Pingora on GitHub: [github.com/cloudflare/pingora](https://github.com/cloudflare/pingora)
- Cloudflare: [cloudflare.com](https://www.cloudflare.com)
- Why Cloudflare built Pingora: [blog.cloudflare.com](https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet/)

Pingora Proxy Manager is an independent open-source project and is not
affiliated with or endorsed by Cloudflare, Inc.

## 🔗 Similar projects

- [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager) — a similar proxy management panel, built on Nginx instead of Pingora.

## 📄 License

[MIT](LICENSE)
