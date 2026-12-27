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
[Quick start](#quick-start) ·
[Features](#features) ·
[Architecture](#architecture) ·
[CLI and MCP](#cli-and-mcp) ·
[Configuration](#configuration)

<br>

<img src="docs/assets/screenshots/dashboard.png" alt="Pingora Proxy Manager dashboard — live resource gauges, traffic chart, security score and DDoS status in the self-hosted reverse proxy panel" width="920">

<br>
<br>

</div>

**Pingora Proxy Manager** is a self-hosted **reverse proxy** and TLS
manager built on [Pingora](https://github.com/cloudflare/pingora),
Cloudflare's Rust proxy framework. It routes domains to your services
with **load balancing**, **GeoIP country routing**, automatic
**Let's Encrypt** certificates, **DDoS protection**, full
**Cloudflare** DNS, cache and Origin CA control, guided
**checklists** for security, performance, DNS and more, an in-panel
**AI assistant**, and a **CLI** plus **MCP server** — managed from a
web panel, with no config files to write or reload.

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

## Features

Reverse proxying, load balancing, GeoIP routing, automatic HTTPS,
Cloudflare control and an AI assistant — in one self-hosted panel:

<br>

| Area | What you get |
|---|---|
| **Proxy** | Proxy, redirection and 404 hosts; TCP streams; per-path locations; WebSocket; Force SSL and HSTS per host; common-exploit blocking plus an opt-in strict scanner block (*.php*/*.asp*/*.cgi*/wp-* → 403); per-host Brotli/gzip upstream compression and cache headers; optional per-host branding (static files + HTML title/icon rewriting); branded error pages for 19 status codes (English/Persian, suppressed behind the Cloudflare CDN where Cloudflare serves its own) |
| **Load balancing** | Multiple weighted upstreams per host — round-robin, weighted, least-connections, IP-hash, ketama consistent hashing — with passive failure marking, active health probes and failover |
| **Geo routing** | Country → upstream rules per host, backed by a GeoIP database that downloads and refreshes itself; a GeoDNS page shows every rule and the database status |
| **TLS** | Let's Encrypt via built-in ACME (HTTP-01, queued issuance, automatic renewal) with one-click SSL per proxy host — the certificate attaches and Force SSL applies only after successful issuance, so a pending/failed issuance never takes the site down; custom certificate upload (server, client and CA certificates); upstream mTLS and downstream client-certificate verification per host; Cloudflare Origin CA certificates issued and installed from the panel; per-SNI certificate store |
| **Panel domain** | Give the panel its own domain and it provisions the proxy host, certificate and HTTPS redirect itself |
| **Cloudflare** | DNS record management, zone settings (SSL mode, TLS, cache, speed), cache purge and cache settings, Origin CA — without opening the Cloudflare dashboard |
| **DDoS & bot protection** | Per-IP and per-host rate limiting with burst allowance, connection caps, automatic bans and sound alerts, IP whitelist; optional datacenter-IP bot challenge (proof-of-work plus puzzle) with verified Google/Bing/Cloudflare bot allowlist |
| **Checklists** | 10 guided checklists — security, performance, SSL, DNS health, availability, Cloudflare, new-domain onboarding, panel hygiene, backup, incident response — 66 items evaluated against live state, with one-click fixes |
| **AI assistant** | In-panel chat with 9 built-in providers (OpenAI, Anthropic, Gemini, NVIDIA NIM, OpenRouter, DeepSeek, Groq, xAI, Mistral) plus custom endpoints; 66 tools that read live panel state and propose changes that apply only after you confirm in chat; navigates the panel on request, archives every conversation, prompt-injection defenses fence tool data as untrusted |
| **Operations** | Dashboard with live resource gauges and traffic chart; monitoring (host/container CPU, memory, disk, network) with 1-minute to 1-week ranges; request-log monitor with filters and retention; admin-gated Prometheus metrics at `GET /api/metrics`; performance test page (latency percentiles, TTFB, history); audit log; notifications with sound |
| **Security** | 30 live security checks with remediation; access lists (IP allow/deny + Basic Auth); TOTP two-factor authentication with recovery codes and OTP step-up for sensitive operations; AES-256-GCM encryption at rest with per-message HMAC integrity; CSP and security headers; SSRF guard on upstreams; optional secret panel path with decoy redirect; role-based users |
| **Interfaces** | Web panel (English/Persian, light/dark), `ppm` CLI, MCP server with 94 tools, REST API |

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

## Architecture

```mermaid
flowchart LR
    client["Clients"] -->|"HTTP / HTTPS"| dp["Pingora data plane<br/>routes · TLS · load balancing<br/>geo routing · DDoS · bot gate · error pages"]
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
    api -->|"HTTP-01"| le["Let's Encrypt"]
```

The control plane writes state to SQLite and publishes a new snapshot;
the data plane picks it up within seconds. Certificate files, the ACME
account, the GeoIP database and the encryption key also live under `/data` — back up that one
volume and you have backed up the whole installation.

## Quick start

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
(Prebuilt tarballs are the 0.2.0 release.)

Prefer building from source by hand? The image contains only the Rust
binary plus the prebuilt panel, so build the frontend first:

```bash
git clone https://github.com/hello963world/pingora-proxy-manager.git
cd pingora-proxy-manager
cd web && npm ci && npm run build && cd ..
docker build -t pingora-proxy-manager:0.2.0 .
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
   (see [Configuration](#configuration)).
4. Optionally set a **panel domain** in Settings so the panel itself
   is served over HTTPS.

<br>

Plain `docker run` works too, with either the prebuilt or a locally built image:

```bash
docker build -t pingora-proxy-manager:0.2.0 .
docker run -d --name pingora-proxy-manager --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.2.0
```

## CLI and MCP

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

`ppm mcp` starts an MCP server over stdio with 94 tools — hosts,
certificates, Cloudflare, logs, settings, checklists, performance and security operations — so an MCP client can operate
the panel directly. Tools carry MCP annotations
(`readOnlyHint`/`destructiveHint`); destructive tools (deletes,
private-key download, Cloudflare connect/disconnect/purge, user
administration, settings changes, first-admin setup, …) require an
explicit `"confirm": true` argument, `ppm mcp --read-only` exposes
only the read-only tools, and first-admin setup over MCP is disabled
unless the operator sets `PPM_MCP_ALLOW_SETUP=1` (its session token
is redacted from the result). The server refuses to start without a
panel token unless setup is explicitly allowed:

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

## Per-host performance, strict blocking and branding

Each proxy host carries `compression_enabled` and
`cache_headers_enabled` (both default on): upstream responses are
compressed with Brotli/gzip per `Accept-Encoding` (never
`text/event-stream`, Range, HEAD, `no-transform` or already-encoded
bodies; body digests are stripped), and cache headers are injected
only when the upstream sent none — a one-year `immutable` policy
only for filenames that really carry a content hash, `no-cache` for
HTML, and never under `/api/` or on Cookie/Authorization/Set-Cookie
responses. An upstream `Cache-Control` is never overridden.

`http_cache_enabled` (default **off**, opt-in) enables Pingora's
**native HTTP cache** (`pingora-cache` 0.9: the `HttpCache` state
machine, the official sharded `lru::Manager<16>` eviction manager, `CacheLock`
stampede protection and the cacheability `Predictor` — no
hand-rolled store). Only public GET/HEAD responses are stored
(never Authorization/Cookie/conditional/If-Range requests, never
Set-Cookie/`private`/`no-store`/`no-cache` responses or
`Vary: *`). Freshness is upstream
`s-maxage`/`max-age` capped by `http_cache_ttl_secs` (default
300), then `Expires` against `Date`; static assets without
explicit headers use that TTL.
`stale-while-revalidate`/`stale-if-error` are honored by Pingora's
`CacheMeta`. Bodies are stored identity and compressed per hit.
Responses carry `X-PPM-Cache: HIT|MISS|BYPASS|STALE` (and `Age`
on hits). Global cap `PPM_HTTP_CACHE_MAX_MB` (default 256,
0 disables), 8 MiB per entry, LRU eviction.

Phase 2 (0.1.4) deepens the cache: **range-from-cache** (a
`Range` request is cache-eligible; the full body is stored on a
miss and `206`/`Content-Range` slices are served from cache,
never re-compressed), the **predictor** (keys whose origin
answered uncacheable bypass lookup next time; counted as
`predictor_bypasses`), optional **file-backed storage**
(`PPM_HTTP_CACHE_DIR=/data/http-cache`: one file per entry,
atomic writes, same caps, entries survive restarts and the
purge registry/LRU are rebuilt from disk at startup; unset
keeps in-memory `MemCache`), and **per-host metrics**
(hits/misses/stores/bypasses/range hits/predictor bypasses/hit
ratio per host in `GET /api/cache/stats`, shown on the Cache
page and in Monitoring). The panel has an independent **Cache**
page (live stats, backend/predictor/range/persistence rows,
per-host opt-in/TTL and counters, purge all/per-host/per-URL).
Admin API: `GET /api/cache/stats`, `POST /api/cache/purge`,
`POST /api/cache/purge-url`,
`POST /api/proxy-hosts/{id}/cache/purge`. Upstream
`X-Forwarded-For`/`X-Real-IP` always carry the bare client IP
(no port, no IPv6 brackets).

Phase 3 (0.1.5) adds protocol depth: **upstream HTTP/2** per host
(`upstream_http2`: ALPN `h2` on TLS origins, h2c prior-knowledge
on plaintext; WebSocket upgrades stay HTTP/1.1), **gRPC**
(`upstream_grpc`: implies upstream h2, `application/grpc`
trailers such as `grpc-status` pass through, and the HTTP cache
plus body compression bypass gRPC requests), **per-host pool
tuning** (`upstream_connect_timeout_secs`,
`upstream_read_timeout_secs`, `upstream_idle_timeout_secs`,
`upstream_tcp_keepalive_secs`, `upstream_pool_size`; 0 = built-in
default) and **UDP streams** (per-client session sockets, idle
expiry, session caps; TCP and UDP may share an incoming port).
Pingora's keepalive pool size is server-global
(`ServerConf::upstream_keepalive_pool_size`), not per-peer, so
`upstream_pool_size` caps concurrent HTTP/2 streams per pooled
connection (`PeerOptions::max_h2_streams`) and pooled-connection
lifetime is governed by the idle timeout. Hosts without the new
fields keep exact pre-0.1.5 behaviour.

Phase 4 (0.1.6) adds observability and identity. **Prometheus
metrics**: `GET /api/metrics` (admin bearer token required, like
every API call; `GET /api/metrics/summary` feeds the Monitoring
card) serves hand-rendered text exposition — build info, uptime,
host/certificate counts, HTTP-cache counters global and per host
(`host` label), cache entries/bytes, and data-plane requests by
host and status class. The exposition is rendered by hand instead
of using the `prometheus` crate: the metric set is small and
fixed and every counter already exists as an atomic, so a registry
crate would add a dependency for string formatting. **Ketama**
load balancing (`lb_algorithm: "ketama"`, `pingora-ketama`):
clients hash by IP onto a continuum of virtual points (160 per
weight unit, member weights honored, capped at 100), so removing
or adding a member remaps only that member's share of clients;
ring points derive from the member's host:port, never its pool
position, and the ring is cached per host. **Upstream mTLS** per
host (`upstream_mtls_enabled` + `upstream_client_cert_id`): the
selected stored certificate is presented as the client
certificate on TLS connections to the origin
(`HttpPeer::client_cert_key`, cached by file mtime); a plaintext
candidate or an unloadable certificate fails the request — never
a silent fallback to no client certificate. When the stored
client PEM carries its issuing chain, those CA certificates also
anchor upstream server verification for the host (the usual
private-PKI shape; a leaf-only PEM keeps the system roots), and
for IP-literal upstreams the name check is skipped while chain
verification stays on (BoringSSL matches SNI as a DNS name, so an
IP SAN could never pass). The assistant gained
network-diagnostic tools (`net_ping`/`net_dig`/`net_curl`,
implemented in-process — the image ships no ping/dig/curl
binaries — with the upstream SSRF guard, timeouts and output
caps), and its working bar now fills from real agent-loop events
streamed over SSE (`POST /api/ai/chat/stream`: stage, provider
token usage, tool executions), not an indeterminate animation. **Downstream
client-certificate verification** per host
(`client_cert_verify_enabled` + `client_cert_ca_id`): connections
whose SNI matches the host must present a certificate chaining to
the selected CA (`SSL_VERIFY_PEER | FAIL_IF_NO_PEER_CERT` with a
per-connection CA store set in the certificate callback; other
hosts never request a certificate), and `request_filter`
fail-closes anything the handshake could not cover (plain HTTP,
resumed sessions). The verified subject is written to the access
log (`client_cert=CN=...`). A CA certificate may be uploaded
without its private key, and clientAuth-only certificates may be
stored for mTLS; neither can be attached as a server certificate
(readiness still requires serverAuth). Hosts without the new
fields keep exact pre-0.1.6 behaviour.

Phase 5 part 1 (0.1.7) adds connection hardening. A pre-TLS
**connection filter** (Pingora's `connection_filter` feature)
drops IPs under an active DDoS ban after TCP accept, before the
TLS handshake; access-list rejection pre-TLS is conservative —
an IP hard-failing every enabled host's access list is dropped,
explicit deny rules only behind the opt-in
`conn_filter_access_list_deny` setting, and the DDoS whitelist
is always exempt so the operator cannot be locked out.
**Downstream timeouts** in Settings: read (default 60s,
Pingora's own; 0 disables), write and minimum send rate apply
hot per session, while the keepalive request limit and HTTP/2
idle timeout ride in `HttpServerOptions` and apply after a
restart (Pingora takes them per service at boot; the request
header read itself keeps Pingora's built-in 60s H1 timeout —
no hook runs before it in Pingora 0.9.1). **Per-host request
size caps**: `max_request_body_bytes` refuses over-cap bodies
with 413 (Content-Length pre-check, then a streaming count in
`request_body_filter` for chunked bodies) and
`max_request_header_bytes` refuses over-cap header blocks with
431; 0 = unlimited. **Downstream TCP connection caps**, global
(`conn_max_connections`) and per-IP
(`conn_max_connections_per_ip`), are enforced in the filter at
accept time with session-hook reconciliation (Pingora has no
connection-close callback; idle entries sweep after 90s).
Prometheus gains `ppm_downstream_connections` and
`ppm_pre_tls_rejected_total`. Defaults preserve pre-0.1.7
behaviour except that banned IPs are now also dropped before
the handshake instead of only receiving the branded 403 after
it.

Phase 5 part 2 (0.1.8) makes load balancing correct under
failure. **Active health checks** now probe https upstreams for
real — a BoringSSL TLS handshake (certificate chain + hostname
verified unless `health_check.verify_tls` is turned off for
self-signed origins; IP-literal hosts skip only the name check,
mirroring the data plane) and an HTTP `GET` whose status must
match `expected_status` (0 = any below 500) and whose body must
contain `expected_body` when set (de-chunked, bounded read).
`health_check.timeout_seconds` (default 3) bounds connect,
handshake and response; `healthy_threshold` /
`unhealthy_threshold` (defaults 1/2, the previous hardcoded
behaviour) count consecutive probe successes/failures;
`health_check.port` overrides the probe port (0 = member port).
**Passive failover**: an upstream 5xx answer or read timeout now
counts toward ejection exactly like a connect failure —
`lb_passive_max_fails` consecutive failures (default 1) eject
the member for the existing backoff ladder (30s doubling to
5min, reset by any non-5xx response). **Retry excludes the
failed member**: connect-phase failures retry the next candidate
for any method (no request bytes were sent); a pre-response
read timeout retries the next candidate only for idempotent
methods with an intact retry buffer and nothing written
downstream — non-idempotent requests are never replayed.
Pingora 0.9.1 cannot retry once a response header exists, so
5xx failover applies to subsequent requests. PPM's pool is its
own (not `pingora-load-balancing`), so the ordered candidate
list walked forward on retry is the `select_with` equivalent:
a failed member is never re-selected within the request, and
the attempt budget is the pool size capped at 3. **Per-member
drain** (`upstreams[].drain`, panel toggle per member): a
drained member receives no new requests and is not a retry
fallback, in-flight requests finish, and a pool with every
member drained answers 503. **Sticky sessions**
(`lb_sticky_cookie`, opt-in per host, default off): responses
carry `Set-Cookie: PPM_STICKY=<FNV-1a hash of member host:port>;
Path=/; HttpOnly; SameSite=Lax` (plus `Secure` on TLS), and
requests bearing it return to that member while it is healthy
and not drained; otherwise the algorithm picks and the cookie
is re-issued. Defaults preserve pre-0.1.8 behaviour except that
a 5xx-answering or read-timing-out member is no longer declared
healthy.

Phase 5 part 3 (0.1.9) deepens the cache again, every item
opt-in per host with pre-0.1.9 defaults. **Real `Vary`
variance**: each named request header selects its own variant
under one primary key (`VarianceBuilder`; Accept-Encoding is
not an axis because bodies are stored identity, and
`Vary: *`/Cookie/Authorization never store), and a URL purge
removes all variants. **Cache-key query stripping**
(`http_cache_strip_query_params`, comma list with trailing-`*`
prefix wildcards such as `utm_*`; the upstream request is
untouched; the CacheKey `user_tag` remains the host id).
**Negative caching** (`http_cache_negative_enabled`, separate
`http_cache_negative_ttl_secs`): 404/410/405/414/501 per
RFC 9111. **`Expires`** is honored when no max-age is present
(invalid/past means stale, never stored). **Per-host caps**
(`http_cache_max_mb` / `http_cache_max_entries`, 0 =
unlimited): a host over its cap evicts its own oldest entries
inside the eviction manager, never another host's.
**Admission policy** (`http_cache_admission`: `always` /
`min_uses_2` / `min_uses_3`, via
`HttpCache::set_admission_policy`). **Sharded eviction**: the
official `lru::Manager<16>` replaces `simple_lru`'s global
lock, with file storage and purge/stats unchanged (file
entries now record their variance; pre-0.1.9 files still
decode). **Background revalidation**
(`http_cache_background_revalidate`, `http_cache_swr_secs`):
stale answers inside the SWR window are served immediately
while Pingora refreshes the entry in a background subrequest
(`ServerSession::Subrequest`); hosts without the toggle keep
the previous behaviour exactly. New counters
(negative/variance hits, admission deferred, background
revalidations, per-host evictions) appear in
`GET /api/cache/stats`, the Cache page and Prometheus.
**Purge by pattern and tag**: `POST /api/cache/purge-pattern`
(glob over the path, `*`/`?`) and `POST /api/cache/purge-tag`
(entries the origin marked with `Cache-Tag` / `Surrogate-Key`;
tags persist in file entries and survive restart), both
host-scopable and exposed on the Cache page. **HEAD** is
served from the GET entry (same key; a HEAD miss never
stores, so it cannot poison the entry). **Partial hits**:
readers start on a body still being filled, on MemCache
(native) and on the file storage (same
streaming-partial-write contract). Cache meta headers are
encoded with **pingora-header-serde** through
`CacheMeta::serialize`. HEAD/partial hits are counted in
stats and Prometheus (`ppm_cache_head_hits_total`,
`ppm_cache_partial_hits_total`).

Phase 5 parts 4-14 (0.2.0) complete the gap analysis, opt-in with
0.1.9 defaults preserved: **operations** (`ServerConf` from
Settings/env — threads, work-stealing, max_retries, global pool,
grace/graceful shutdown, upgrade sock; internal checksummed
backup/restore with staged boot-time apply and rollback copy;
Docker recreate is health-gated with the previous image kept,
process upgrade via upgrade sock + SIGQUIT), **protocol/TLS**
(gRPC-Web bridge, zstd, per-host ALPN/min-max TLS/ciphers/curves,
OCSP stapling fail-open, ACME DNS-01 via Cloudflare incl.
wildcards, PROXY protocol inbound on the TLS listener from
trusted CIDRs and outbound v1/v2), **observability** (latency
histogram, upstream/LB/connection metrics, request ID, timing
headers and log fields), **manipulation/auth** (custom headers,
Host override, rewrite/strip-prefix, per-path redirects, CORS,
forward-auth fail-closed, geo allow/block, custom WAF rules),
**peer depth** (full PeerOptions surface, h2c, downstream H2
options, per-host HTTP/2 via ALPN, WebSocket timeout with
transport-level ping), **discovery/balancing** (DNS service
discovery, Random, FNVHash with configurable key, circuit
breaker), **limits/telemetry** (`pingora-limits`, foundations
on loopback, Sentry with write-only DSN), **TLS/listener**
(SNI override, per-host upstream CA, reuseport/fastopen/DSCP,
HSTS/security headers, TLS passthrough SNI routing, stream TLS
termination/origination), **DNS/egress** (DNS TTL, Happy
Eyeballs ordering, request mirroring). **HTTP/3** is not
claimed: Pingora 0.9.1 has no HTTP/3 listener and `h3` remains
0.0.x pre-1.0; `http3_enabled` logs this and H1/H2 keep serving.
The **assistant** now covers the whole panel (notifications
list/get/read/dismiss from the same server-side derivation as
the bell, audit/panel logs, metrics, cache, geoip, bot, DDoS,
perf, backup, ops) with confirmation-gated, audited writes, and
the Logs page has a manual **clear logs** button (access +
request logs; the audit log is never cleared and records the
clear).

The AI assistant chat (0.1.5) keeps confirmation cards inline in
the conversation timeline (similar proposals grouped into one
card with one decision, continuation replies below the card),
paginates the conversation archive and older-message loading,
auto-prunes request/audit logs by the retention settings, opens
wider (560px), and has a Stop button while a reply is generating;
the typing indicator is replaced by a working indicator (coss
Spinner + indeterminate Progress).

Two opt-in per-host switches default off:

- `exploit_block_strict` — scanner probes (`*.php*`, `*.asp*`,
  `*.cgi*`, `wp-*`, xmlrpc/phpMyAdmin/.env-style paths) get 403
  before the upstream. Enable it only on hosts that do not run
  PHP/WordPress applications.
- `branding_enabled` — serves `/logo.svg`, `/favicon.ico`,
  `/apple-touch-icon.png`, `/site.webmanifest` and `/nastaro/*`
  from `<data>/branding/<host-id>/` (missing files fall through to
  the upstream), and rewrites HTML outside API/JMAP/auth paths:
  the configured `branding_title_from` → `branding_title_to` title,
  favicon/apple-touch-icon/manifest links to `/nastaro/...`
  (integrity dropped), and `/nastaro/branding.js` injected before
  `</body>`. Rewriting is bounded (2 MiB) and fail-safe: oversized
  or non-UTF-8 HTML streams through untouched.

Force SSL is exactly `ssl_forced`: attaching a certificate alone
never redirects HTTP, and `force_ssl: false` in one-click SSL
applies immediately.

## Configuration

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
| `PPM_PANEL_SECRET_PATH` | — | Forces the secret panel path (empty forces it off) — recovery override for the Settings value |
| `PPM_SETUP_TOKEN` | generated by `install.sh` | One-time token the first-admin setup form requires until the first administrator exists; the installer generates a random one and prints it once |

## Security notes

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
  also activates OTP step-up confirmation for sensitive operations. The
  security checks page will keep reminding you until you do.
- Panel stealth (secret path, decoy redirect) and the datacenter bot
  challenge are configurable in Settings and off by default; the IP
  whitelist always bypasses them, so you cannot lock yourself out.

## Backup and upgrades

All state — database, certificates, ACME account, GeoIP database and
the encryption key — lives in the `/data` volume. Back it up as-is
(without `encryption.key`, encrypted chats and secrets cannot be
recovered):

```bash
docker run --rm -v ppm-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/ppm-data.tgz -C /data .
```

Upgrading is rebuilding the image and recreating the container with the
same volume; the database migrates itself on boot.

Upgrade notes for the 2026-12-26 root-audit build (`cba6329`, still
tagged `0.1.4`):

- Existing bot-challenge pass cookies are invalidated once; visitors
  solve one fresh challenge.
- MCP destructive tools require `"confirm": true`; first-admin setup
  over MCP requires `PPM_MCP_ALLOW_SETUP=1`.
- Enabling TOTP now requires the current password.
- A host referencing a deleted certificate or access list fails
  validation on update until the dangling reference is detached
  (proxying itself fails closed with 503 for a dangling access list).
- Compression is skipped for credentialed traffic (Authorization,
  Cookie, Set-Cookie, private/no-store) as a BREACH guard; cache
  headers are never injected over upstream Expires/Pragma/Vary or on
  query-string responses.

## Documentation

Full documentation — installation, every panel page (including DDoS
protection, GeoDNS, checklists, security, the AI assistant, performance
and panel stealth), Cloudflare, CLI, MCP and the REST API, in English
and Persian:

**https://hello963world.github.io/pingora-proxy-manager/**

Design contract that lives in this repository: [ACME.md](ACME.md)
(certificate issuance and renewal).

## Development

```bash
cd server && source build-env.sh && cargo test   # 319 tests
cd web && npm ci && npm run build                # panel frontend
cd cli && cargo build --release                  # ppm CLI + MCP server
./tests/integration.sh                           # end-to-end HTTP scenarios
```

## Built on Pingora by Cloudflare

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

## Similar projects

- [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager) — a similar proxy management panel, built on Nginx instead of Pingora.

## License

[MIT](LICENSE)
