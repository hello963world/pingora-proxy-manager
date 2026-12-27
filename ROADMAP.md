# PPM development roadmap — Pingora capability phases

Upstream: Cloudflare Pingora. Current locked version **0.9.1**
(checked 2026-12-27: 0.9.1 is the latest published release; the
repo already builds against it, so no upgrade was needed).

## Gap analysis (Pingora 0.9 capability vs PPM)

| Pingora capability | PPM state |
|---|---|
| HTTP/1.1 + HTTP/2 proxy, TLS termination (BoringSSL), per-SNI certs | Done (data plane, dynamic cert store) |
| Load balancing (round-robin/weighted/least-conn/IP-hash, health checks) | Done (own pool on Pingora peers) |
| Native HTTP cache (`pingora-cache`: HttpCache, MemCache, simple_lru eviction, CacheLock, stale windows, revalidation) | **Done in 0.1.3** (per-host opt-in + Cache page) |
| Cache predictor (`predictor::Predictor`) | **Done in 0.1.4** (bypass counted global + per-host) |
| File-backed cache storage (custom `Storage` impl; upstream MemCache is in-memory) | **Done in 0.1.4** (`PPM_HTTP_CACHE_DIR`, restart persistence) |
| Range serving from cache (native range filter) | **Done in 0.1.4** (Range eligible, If-Range bypasses, 206 from cache) |
| Upstream connection pooling / keepalive tuning | Defaults only — phase 3 |
| HTTP/2 upstream, gRPC proxying | Not exposed — phase 3 |
| TCP/UDP proxy (`pingora` L4) | TCP streams done; UDP not — phase 3 |
| Prometheus metrics (`pingora-prometheus`) | Not exposed — phase 4 |
| Rate limiting primitives | Own implementation done |
| Ketama consistent hashing (`pingora-ketama`) | Not used (IP-hash instead) — phase 4 |
| mTLS upstream / client-cert verification | Not exposed — phase 4 |
| Subrequests / background revalidation spawning | Not used — phase 2 (with predictor) |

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

### Phase 3 — Protocol depth
Upstream HTTP/2 + gRPC toggle per host, connection-pool tuning
per host (keepalive, pool size, timeouts), UDP streams.
Acceptance: h2 upstream proof against a local fixture; pool
settings reflected in peer options; UDP echo fixture passes.

### Phase 4 — Observability & identity
Prometheus `/metrics` (admin-gated), ketama LB strategy,
upstream mTLS (client cert per host), downstream client-cert
verification toggle.
Acceptance: metrics scrape shows cache/host counters; ketama
distribution test; mTLS fixture handshake succeeds/fails as
configured.
