# PPM development roadmap — Pingora capability phases

Upstream: Cloudflare Pingora. Current locked version **0.9.1**
(checked 2026-12-27: 0.9.1 is the latest published release; the
repo already builds against it, so no upgrade was needed).

## Gap analysis (Pingora 0.9 capability vs PPM)

| Pingora capability | PPM state |
|---|---|
| HTTP/1.1 + HTTP/2 proxy, TLS termination (BoringSSL), per-SNI certs | Done (data plane, dynamic cert store) |
| Load balancing (round-robin/weighted/least-conn/IP-hash/ketama, health checks) | Done (own pool on Pingora peers; ketama in 0.1.6, LB correctness in 0.1.8) |
| Native HTTP cache (`pingora-cache`: HttpCache, MemCache, sharded lru eviction (0.1.9), CacheLock, stale windows, revalidation) | **Done in 0.1.3** (per-host opt-in + Cache page) |
| Cache predictor (`predictor::Predictor`) | **Done in 0.1.4** (bypass counted global + per-host) |
| File-backed cache storage (custom `Storage` impl; upstream MemCache is in-memory) | **Done in 0.1.4** (`PPM_HTTP_CACHE_DIR`, restart persistence) |
| Range serving from cache (native range filter) | **Done in 0.1.4** (Range eligible, If-Range bypasses, 206 from cache) |
| Upstream connection pooling / keepalive tuning | **Done in 0.1.5** (per-host timeouts/keepalive; pool size = max h2 streams per pooled connection — Pingora's keepalive pool size is server-global, not per-peer) |
| HTTP/2 upstream, gRPC proxying | **Done in 0.1.5** (per-host toggles, ALPN h2 / h2c, gRPC trailers, cache+compression bypass) |
| TCP/UDP proxy (`pingora` L4) | **Done in 0.1.5** (TCP + UDP streams, per-client UDP sessions) |
| Prometheus metrics (`pingora-prometheus`) | **Done in 0.1.6** (admin-gated `GET /api/metrics`, hand-rendered exposition — no registry crate, see README) |
| Rate limiting primitives | Own implementation done |
| Ketama consistent hashing (`pingora-ketama`) | **Done in 0.1.6** (`lb_algorithm: "ketama"`, client-IP key, per-host cached ring) |
| mTLS upstream / client-cert verification | **Done in 0.1.6** (per-host upstream client cert via `HttpPeer::client_cert_key`; per-SNI downstream verify in the certificate callback + fail-closed request gate) |
| Subrequests / background revalidation spawning | **Done in 0.1.9** (phase 5 part 3: opt-in per host, stale served while a background subrequest refreshes) |
| Cache variance / admission policy | **Done in 0.1.9** (real Vary variants, query-param strip key, `set_admission_policy` min-uses, negative caching, Expires, per-host caps) |
| Cache purge pattern/tag, HEAD from GET entry, partial hit, header-serde meta | **Done in 0.1.9** (glob path purge + `Cache-Tag`/`Surrogate-Key` tag purge persisted in file entries; HEAD shares the GET key and never stores; streaming partial write on MemCache and FileCache; `CacheMeta` header section is pingora-header-serde) |
| ConnectionFilter before TLS (`connection_filter` feature) | **Done in 0.1.7** (phase 5 part 1: banned / access-list-denied IPs dropped pre-handshake, TCP caps) |
| Downstream timeouts + `HttpServerOptions` (keepalive limit, h2 idle) | **Done in 0.1.7** (phase 5 part 1; keepalive/h2-idle are boot-time, restart-applied) |

## Phases

### Phase 1 — 0.1.3 (done)
Native Pingora cache + independent Cache panel page (stats,
per-host opt-in/TTL, purge all/host/URL), fa/en, release images
amd64+arm64, deploy to all panels.
Acceptance: cargo test + frontend build green; functional
HIT/MISS/purge/private/Set-Cookie proof; visual check of the
Cache page; live version evidence on every panel.

### Phase 2 — 0.1.4 Cache depth (done)
Cache predictor wiring, range-from-cache, optional file-backed
storage (`PPM_HTTP_CACHE_DIR`) with a size cap and restart
persistence, per-host cache metrics in Monitoring; bare-IP
`X-Forwarded-For`/`X-Real-IP` regression fix.
Acceptance met: range request served from cache with correct
206/Content-Range (functional fixture, upstream hit once);
predictor bypass measured (`predictor_bypasses` counter +
BYPASS label); cache survives restart (SIGKILL) when file
storage is enabled, purge after restart removes the entry.

### Phase 3 — 0.1.5 Protocol depth (done)
Upstream HTTP/2 + gRPC toggle per host (ALPN `h2` on TLS, h2c
prior-knowledge on plaintext; gRPC trailers preserved, cache and
compression bypassed for gRPC, WebSocket upgrades stay h1),
connection-pool tuning per host (connect/read/idle timeouts, TCP
keepalive, pool size), UDP streams (per-client session sockets,
idle expiry, caps; TCP/UDP share a port number).
Pool-size note: Pingora 0.9.1 `PeerOptions` has no per-peer pool
size — `upstream_keepalive_pool_size` is server-global
(`ServerConf`, default 128). The per-host `upstream_pool_size`
therefore caps concurrent h2 streams per pooled connection
(`max_h2_streams`), and pooled lifetime is the per-host idle
timeout.
Acceptance met: h2 upstream proof against a local fixture
(toggle on = h2 at the origin, off = h1); gRPC call returns
`grpc-status: 0` trailers intact; pool settings reflected in
peer options (unit tests); UDP echo fixture passes with two
simultaneous clients and no reply crossover.

### Phase 4 — 0.1.6 Observability & identity (done)
Prometheus `/api/metrics` (admin-gated, hand-rendered exposition;
`/api/metrics/summary` for the Monitoring card), ketama LB
strategy (`pingora-ketama`, client-IP key, weights capped at 100,
ring cached per host, points derived from member host:port),
upstream mTLS (client cert per host via
`HttpPeer::client_cert_key`, mtime-cached, fail-closed on load
error or plaintext candidate), downstream client-cert
verification per host (per-SNI `SSL_VERIFY_PEER |
FAIL_IF_NO_PEER_CERT` + per-connection CA store in the
certificate callback, client CA list advertised, fail-closed
gate in `request_filter` for plain HTTP / resumed sessions,
verified subject in the access log). CA certificates upload
without a private key; clientAuth-only certificates store for
mTLS but can never attach as server certificates.
Acceptance met: metrics scrape shows cache/host/request counters
and rejects tokenless calls; ketama distribution + minimal-remap
unit tests; mTLS fixture (origin requiring a client cert: 200
with the toggle on, handshake failure without; downstream verify
host: no cert and rogue-CA cert rejected, CA-signed cert 200,
other host unaffected).

### Phase 5 — every gap-analysis item (in progress)
Owner order 2026-12-27: implement everything, as well as
possible. Phase 5 therefore covers **all** items of the
2026-12-27 gap analysis of PPM 0.1.6 vs Pingora 0.9.1 — the
seven sections below plus the supplementary sections 8–14 —
each its own version/release, defaults unchanged, new
behaviour opt-in. Anything Pingora 0.9.1 cannot do is
reported with source evidence and the closest complete
alternative is implemented instead.
1. **Connection hardening — Done in 0.1.7.** Pre-TLS
   `ConnectionFilter` (feature `connection_filter`): IPs under an
   active DDoS ban are dropped after TCP accept, before the TLS
   handshake; access-list rejection pre-TLS is conservative
   (all-hosts hard-fail always, explicit deny rules behind an
   opt-in toggle, whitelist always exempt). Downstream timeouts
   in Settings: read (default 60s = Pingora's own), write,
   min-send-rate (hot-applied per session), keepalive request
   limit and h2 idle timeout (`HttpServerOptions`, boot-time —
   restart-applied, Pingora takes them per service). Per-host
   request size caps (`max_request_body_bytes` → 413 via
   Content-Length pre-check + streaming count in
   `request_body_filter`; `max_request_header_bytes` → 431;
   0 = unlimited). Downstream TCP connection caps, global and
   per-IP, enforced in the filter with session-hook
   reconciliation (Pingora 0.9.1 has no connection-close
   callback; see conn.rs for the sweep semantics). Defaults
   preserve pre-0.1.7 behaviour except the banned-IP pre-TLS
   drop. Known Pingora limits: no hook runs before the request
   header is read, so header-phase slowloris keeps Pingora's
   built-in 60s H1 read timeout; read/min-send-rate setters are
   H1-only upstream (write timeout also covers H2).
2. **LB correctness — Done in 0.1.8.** Real HTTPS health probes
   (BoringSSL handshake + HTTP GET; chain/hostname verified
   unless `verify_tls` off) with configurable timeout,
   healthy/unhealthy thresholds (defaults 1/2 = previous
   hardcoded), probe-port override, status + body-substring
   validators. Passive failover: 5xx answers and read timeouts
   count toward `lb_passive_max_fails` (default 1) ejection on
   the existing 30s→5min backoff. Retry excludes the failed
   member (ordered candidate list walked forward — the
   `select_with` equivalent in PPM's own pool, since PPM does
   not use `pingora-load-balancing`): connect-phase for any
   method, pre-response read timeout only for idempotent
   methods with intact retry buffer; Pingora 0.9.1 cannot retry
   after a response header, so 5xx failover is next-request.
   Per-member drain (no new requests, not a fallback,
   all-drained = 503). Opt-in cookie sticky (`PPM_STICKY`,
   FNV-1a member hash, default off).
3. **Cache depth 2 — Done in 0.1.9.** Real `Vary` variance
   (per-header variants under one primary key, purge removes
   all variants; `*`/Cookie/Authorization never store),
   cache-key query-parameter stripping (prefix wildcards),
   negative caching (404/410/405/414/501, opt-in, separate
   TTL), `Expires` freshness without max-age, per-host
   byte/entry caps enforced in the eviction manager by
   user_tag, configurable admission (`always`/`min_uses_2`/
   `min_uses_3` via `set_admission_policy`), sharded
   `lru::Manager<16>` eviction replacing `simple_lru`
   (file storage records variance, v1 files still decode),
   background revalidation via subrequest (opt-in SWR window;
   default behaviour unchanged). Plus the remaining cache
   items from the gap analysis: purge by path glob pattern
   and by cache tag (`Cache-Tag` / `Surrogate-Key`, persisted
   in file entries, registry rebuilt on restart), HEAD served
   from the GET entry (a HEAD miss never stores), partial
   hits on both storages (FileCache mirrors MemCache's
   streaming-partial-write contract), and header-serde meta
   encoding (`CacheMeta::serialize` header section).
4. **Operations — Done in 0.2.0.** `ServerConf` from panel
   settings/env (threads, work-stealing/NoSteal, listener tasks,
   max_retries, global keepalive pool, grace/graceful-shutdown
   timeouts, upgrade sock, pid/error log, CA file, client bind,
   offload pools, blocking threads), graceful shutdown via
   Pingora's own signal handling (grace `None` keeps the upstream
   300s default), internal backup/restore (checksummed archive,
   staged restore applied at boot, pre-restore rollback copy).
   Zero-downtime: process upgrade via upgrade sock + SIGQUIT is
   supported by Pingora; Docker container recreate is not
   zero-downtime by itself — the deploy procedure keeps the old
   container/image for rollback and health-gates the new one.
5. **Protocol & TLS — Done in 0.2.0.** gRPC-Web bridge
   (opt-in per host), zstd (opt-in), ALPN fallback/per-host,
   min/max TLS + ciphers + curves per host, OCSP stapling
   (fail-open), ACME DNS-01 via Cloudflare incl. wildcards,
   PROXY protocol inbound (PreTls, trusted CIDRs) and outbound
   v1/v2. Plain-HTTP inbound PROXY protocol has no Pingora hook
   and is not offered; TLS listener and streams cover it.
6. **Observability — Done in 0.2.0.** Latency histogram,
   upstream/LB/connection/inflight/TLS/bytes/WAF/geo/circuit/
   mirror metrics (Prometheus + JSON summary), request ID,
   Server-Timing/X-PPM-Timing, request-log request_id/upstream_ms/timing.
7. **Manipulation & auth — Done in 0.2.0.** Custom request/
   response headers, Host override, rewrite/strip-prefix,
   per-path redirects, CORS, forward-auth (fail-closed,
   SSRF-guarded), geo allow/block, custom WAF rules.
8. **Peer & protocol depth — Done in 0.2.0.** PeerOptions
   surface (timeouts, bind, DSCP, fast-open, recv buf, h2
   windows/ping, extra proxy headers, curves, second keyshare,
   CONNECT proxy), downstream h2c + H2 options, real per-host
   downstream HTTP/2 via ALPN, WebSocket timeout; WS ping is
   transport-level (TCP keepalive probe) because Pingora tunnels
   upgraded connections opaquely — no WS frame injection.
9. **Discovery & balancing — Done in 0.2.0.** DNS service
   discovery (last-good set on failure), Random, FNVHash with
   header/cookie/query/IP key, circuit breaker, least-conn/IP-hash.
10. **Limits & telemetry — Done in 0.2.0.** `pingora-limits`
    inflight guard + exact counter, foundations telemetry
    (loopback), Sentry (write-only DSN).
11. **TLS & listener depth — Done in 0.2.0.** SNI override,
    independent upstream CA per host, listener reuseport/
    fastopen/DSCP/buffers/ipv6-only, HSTS + security headers,
    TLS passthrough with SNI routing, stream TLS termination/
    origination + PROXY protocol + reuseport/fastopen/DSCP.
12. **DNS & egress — Done in 0.2.0.** Per-host DNS cache TTL,
    Happy Eyeballs address ordering (IPv6/IPv4 interleave;
    Pingora owns the connect race), request mirroring
    (method/percent, 64KiB body cap, SSRF-guarded).
13. **HTTP/3 — Evidence-closed in 0.2.0.** Pingora 0.9.1 has no
    HTTP/3 listener; Quinn is mature but `h3`/`h3-quinn` remain
    0.0.x pre-1.0, so no production HTTP/3 is claimed or
    advertised. The `http3_enabled` setting logs this explicitly
    and H1/H2 keep serving; revisit when h3 reaches 1.0 or
    Pingora ships a listener.
14. **Remainder sweep — Done in 0.2.0.** Header-serde meta and
    purge pattern/tag verified from 0.1.9; `upstream_modules`
    feature enabled (no default upstream module; compression/
    cache stay in PPM hooks); listener options, L4 stream TLS,
    background services (foundations), memory-cache/TinyUFO via
    pingora-cache, session tickets via BoringSSL defaults,
    rate-limit scopes (global/per-host/per-IP), error pages.
    Assistant: full-panel tool coverage incl. server-side
    notifications (list/get/read/dismiss), audit/panel logs,
    manual log clear (UI button + API + assistant tool, audited;
    audit log itself is never cleared), metrics/cache/geoip/bot/
    ddos/perf/backup/ops tools — writes stay confirmation-gated
    and audited.

### 0.2.1 — owner fixes (done)
Container-memory history persists the host-share percent when the
container has no cgroup limit (Monitoring series no longer empty);
`PPM_OWNER_EMAIL` reconciles the panel owner at boot (sole owner +
admin guaranteed; admins cannot delete/demote/disable the owner);
notification bell icon bolder; panel auto-refreshes and clears its
client caches when the server version changes; README rewritten
features-only with icons. Acceptance: cargo test + frontend build
green, performance fixture re-run, visual check, release images
amd64+arm64, GitHub release, deploy to all panels with live
version/owner/container-memory evidence.

### 0.2.2 — mobile panel, interface sounds, dual-model assistant (done)
Whole panel redesigned for mobile (320-430px and small tablets):
card layouts instead of squeezed tables, no horizontal scrolling,
stacked settings/form rows, compact header, large touch targets,
fa/en RTL verified by screenshots and DOM geometry (overflow 0).
Gentle interface sounds for success/warning/error/confirm and
incomplete forms, with on/off and volume settings, only after user
interaction. Form errors scroll to and highlight the first problem
field with a plain-language fix guide and a real example (fa/en);
server field errors map back to their fields. Assistant: engineering
advice with prioritized recommendations and ready-made reports, file
attachments in chat (images/text, 4 x 5MB, server-side re-validation,
history keeps metadata only), and two definable models per provider —
a fast vision model producing structured findings for a stronger
analysis model, with transparent fallback. Acceptance: cargo test
343/343, frontend build green, fixture with mock provider proving
vision->analysis routing, visual mobile check fa/en, release images
amd64+arm64, GitHub release, deploy to all panels with live evidence.

### 0.2.3 — zero console warnings (done)
Root fixes for the four console warnings reported from the live
panel: boot theme/lang code moved from an inline script to external
/boot.js so CSP is script-src 'self' with no hash and no
unsafe-inline; the IRANSans font preload removed (unused on English
sessions; @font-face swap + metric overrides keep CLS at zero); the
sfx module now creates/resumes its AudioContext only after the
first user gesture, like lib/sound.ts, so polling notification
sounds never trip the autoplay policy; Lenis smooth scrolling
removed entirely (window and assistant chat) in favor of native
compositor scrolling, eliminating Firefox's scroll-linked
positioning warning and async-panning jank. Acceptance: real
browser console capture fa/en desktop+mobile with all four warnings
absent, cargo test, frontend build, fixture, release images
amd64+arm64, GitHub release, deploy to all panels with live evidence.

### 0.2.4 — dark/light toggle in the mobile header (done)
The dark/light theme toggle now stays in the mobile header next to
search and notifications (it previously hid below 560px), in the
same 36px coss control box, fa/en RTL, switching instantly and
persisting via boot.js with no flash. The login email field gained
autocomplete="username", clearing Chromium's verbose autocomplete
message. Acceptance: real-browser screenshots at 390px and 320px
in fa/en and both themes with zero horizontal overflow and an
empty console, cargo test, frontend build, fixture, release
images amd64+arm64, GitHub release, deploy to all panels with
live evidence.
