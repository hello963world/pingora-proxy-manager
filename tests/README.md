# Tests — Pingora Proxy Manager

## integration.sh

End-to-end HTTP scenarios for a running test instance, following the
verification plan in KICKOFF.md section 7. The script is plain bash + curl
(+ python3 only for reading JSON fields) and prints one numbered PASS/FAIL
line per scenario, a summary line, and exits non-zero on any failure.

### Run

The instance under test must already be running with the test-port mapping
(built locally, transferred to the test server as an image tarball — the
test server never builds):

| Host port | Container port | Role |
|---|---|---|
| 18080 | 80 | HTTP data plane |
| 18443 | 443 | HTTPS data plane |
| 18081 | 81 | Admin UI + API (localhost on the server) |

```bash
ADMIN_PASSWORD='...' ./tests/integration.sh
# With a setup-token-gated fresh instance:
ADMIN_PASSWORD='...' PPM_SETUP_TOKEN='...' ./tests/integration.sh
```

`ADMIN_PASSWORD` is required from the environment — the script has no
default password. Run it where the admin port is reachable on
localhost (on the test server itself, or through an SSH tunnel); do
not publish the admin port publicly for the suite.

### Scenarios (13)

1. Health endpoint returns 200
2. Setup creates the first admin (idempotent: already-done is accepted)
3. Login returns a bearer token
4. Create proxy host
5. Proxy host answers on 443
6. Unknown host returns 404
7. HTTP redirects to HTTPS for a known host
8. Access list denying the client IP returns 403
9. Disabled proxy host returns 404 or 503
10. Certificate actions on a letsencrypt cert: renew queues an ACME
    request (200, `status: "queued"`), validate is 422 and download is
    404 while no certificate file exists, test-http returns a report
11. Certificate actions on a custom cert (embedded self-signed fixture):
    validate parses the PEM and persists `expires_at` from the
    certificate itself, renew is 409, download returns the PEM
12. Access-log endpoints: global log, per-host log (both shapes), 404
    for an unknown host id, 400 for an invalid `source`
13. Cleanup deletes everything the script created and restores
    `allow_private_upstreams` to its pre-suite value (also via an EXIT
    trap when the suite aborts)

### Configuration (env)

| Variable | Default | Meaning |
|---|---|---|
| `BASE` | `127.0.0.1` | Host the test ports are published on |
| `HTTP_PORT` / `HTTPS_PORT` / `ADMIN_PORT` | `18080` / `18443` / `18081` | Published test ports |
| `ADMIN_BASE` | `http://$BASE:$ADMIN_PORT` | Full admin base URL override |
| `TEST_HOST` / `DENY_HOST` | `ppm-test.local` / `ppm-deny.local` | Virtual hosts created by the script |
| `ADMIN_EMAIL` | `admin@ppm-test.local` | First-admin email for a fresh instance |
| `ADMIN_PASSWORD` | — (required) | First-admin password; must be set in the environment, no default |
| `PPM_SETUP_TOKEN` | — | Setup token, when the instance was deployed with one |
| `UPSTREAM_HOST` / `UPSTREAM_PORT` | `127.0.0.1` / `81` | Proxy target, addressed container-internally (defaults to the admin service itself) |
| `*_PATH` (`HEALTH_PATH`, `PROXY_HOSTS_PATH`, `CERTIFICATES_PATH`, `LOGS_PATH`, ...) | `/api/...` | API route overrides, one per resource; defaults match the verified contract below |

## API contract (verified against server/src/api.rs, 2026-12-11)

The script's defaults were reconciled line-by-line with the backend on
2026-12-11; this section is the contract as implemented, not assumed:

1. **Health endpoint**: `GET /api/health` on the admin port, no auth,
   returns 200 `{"status": "ok", "version": ...}`. The Dockerfile
   `HEALTHCHECK` depends on this exact path. (The crane-assembled image
   built by `deploy/build-image.sh` has no curl and therefore no
   HEALTHCHECK; `deploy/deploy-test.sh` polls this endpoint from the
   host instead.)
2. **API paths and shapes** used by the script:
   - `POST /api/setup` with `{name, email, password}` creates the first
     admin (409 once an admin exists)
   - `POST /api/auth/login` with `{email, password}` returns `{token}`
   - `POST /api/proxy-hosts` creates a host and returns its `id`;
     `POST /api/proxy-hosts/{id}/toggle` flips `enabled` (there is no
     `/disable` route); `DELETE /api/proxy-hosts/{id}` removes it
   - `POST /api/access-lists` with `clients: [{address, directive}]` and
     `auth_items: [{username, password}]` creates an access list and
     returns its `id`; a host references it via `access_list_id`;
     `DELETE /api/access-lists/{id}` removes it
   - Certificates: `POST /api/certificates` with
     `{domain_names, provider: "letsencrypt"|"custom", auto_renew}`;
     custom uploads pass the PEM pair as `cert_pem` / `key_pem`
     (upload-only fields, never returned by GET). Actions:
     `POST /api/certificates/{id}/renew` (letsencrypt: 200
     `{"status": "queued", "acme_request_id": ...}` — the ACME client
     phase has not landed, nothing is re-issued yet; custom: 409),
     `POST /api/certificates/{id}/validate` (parses
     `/data/certs/<id>.crt`; 422 when no file exists; on success returns
     the inspection report and persists `expires_at` parsed from the
     certificate), `POST /api/certificates/{id}/test-http` (200 with a
     per-domain port-80 probe report), `GET|POST
     /api/certificates/{id}/download` (200 with the stored PEM pair;
     404 when no file exists)
   - Access logs: `GET /api/logs?source=global|<proxy-host-id>&limit=n`
     and `GET /api/proxy-hosts/{id}/logs?limit=n` return
     `{"lines": [...]}` tailed from `/data/logs/access.log` (written by
     the data plane; a missing file reads as an empty list). An invalid
     `source` is 400, an unknown host id is 404.
3. **Data-plane redirect rule** (server/src/proxy.rs): on plain HTTP a
   host redirects to HTTPS only when `ssl_forced` is set or a
   certificate is attached; otherwise it is proxied over HTTP. Scenario
   4 therefore creates its host with `ssl_forced: true` so scenario 7
   can assert the redirect.
4. **Binary name**: the server crate produces a binary named
   `pingora-proxy-manager` (the Dockerfile copies exactly that artifact).
5. **Frontend build output**: `npm run build` in `web/` emits static files
   into `web/dist`, which the image serves from `/app/frontend`
   (`PPM_WEB_DIR`).
6. **Volume ownership**: the runtime image runs as uid 10001 with
   `/app` root-owned read-only; state lives in the named `ppm-data`
   volume mounted at `/data` (Docker seeds it with the image
   directory's ownership, so no host directory preparation is needed).

## Not covered here

- ACME issuance end-to-end needs a public domain and the Let's Encrypt
  staging environment; its verification scenarios are specified in
  ACME.md section 12 and run manually on the test server.
- WebSocket handshake and load/performance checks are out of scope for this
  script (the test server is deliberately weak; numbers from it would not
  be meaningful).
