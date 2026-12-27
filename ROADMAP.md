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
4. Operations — ServerConf from panel/env, explicit graceful
   shutdown, internal backup/restore, zero-downtime upgrade
   evaluation in Docker.
5. Protocol & TLS — gRPC-Web bridge, zstd compression, ALPN
   fallback/per-host, min-TLS/ciphers per host, OCSP stapling,
   ACME DNS-01/wildcard, PROXY protocol via PreTls hook.
6. Observability — latency histograms, upstream/LB/connection
   metrics, request ID, timing breakdown.
7. Manipulation & auth — custom headers, rewrite/strip-prefix,
   per-path redirects, CORS, forward-auth, geo-blocking,
   custom WAF rules.
8. Peer & protocol depth — full `PeerOptions` surface in the
   panel (every option Pingora 0.9.1 exposes), downstream
   h2c and real per-host downstream HTTP/2 control (the
   per-host h2 field must drive the data plane, not only the
   form), WebSocket ping/pong handling.
9. Discovery & balancing depth — service discovery for
   upstreams, Random and FNVHash load balancing with a
   configurable key, circuit breaker.
10. Limits & telemetry — `pingora-limits` integration,
    foundations telemetry, Sentry reporting.
11. TLS & listener depth — SNI override, independent CA per
    host, listener `reuseport`, HSTS / security headers,
    TLS passthrough with SNI routing.
12. DNS & egress — DNS resolver with Happy Eyeballs,
    request mirroring.
13. HTTP/3 — only with a mature library compatible with the
    Pingora 0.9.1 stack; otherwise precise source evidence
    of why not, and the closest complete alternative.
14. Remainder sweep — every other missing/partial row of the
    2026-12-27 gap analysis not covered above, closed out
    item by item with evidence.
