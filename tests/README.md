# Tests — Pingora Proxy Manager

Project owner: Abolfazl Ghasemi (hello963world)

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
./tests/integration.sh
BASE=13.62.45.102 ./tests/integration.sh
```

### Scenarios (10)

1. Health endpoint returns 200
2. Setup creates the first admin (idempotent: already-done is accepted)
3. Login returns a bearer token
4. Create proxy host
5. Proxy host answers on 443
6. Unknown host returns 404
7. HTTP redirects to HTTPS for a known host
8. Access list denying the client IP returns 403
9. Disabled proxy host returns 404 or 503
10. Cleanup deletes everything the script created

### Configuration (env)

| Variable | Default | Meaning |
|---|---|---|
| `BASE` | `127.0.0.1` | Host the test ports are published on |
| `HTTP_PORT` / `HTTPS_PORT` / `ADMIN_PORT` | `18080` / `18443` / `18081` | Published test ports |
| `ADMIN_BASE` | `http://$BASE:$ADMIN_PORT` | Full admin base URL override |
| `TEST_HOST` / `DENY_HOST` | `ppm-test.local` / `ppm-deny.local` | Virtual hosts created by the script |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | throwaway test values | First-admin credentials for a fresh instance |
| `UPSTREAM_HOST` / `UPSTREAM_PORT` | `127.0.0.1` / `81` | Proxy target, addressed container-internally (defaults to the admin service itself) |

## Registered assumptions (infra track)

These assumptions are owned by the infrastructure track and must be checked
against the API track's final contract before the first real run; every one
of them is a single default in `integration.sh` or in the `Dockerfile`, not
spread through the code:

1. **Health endpoint**: `GET /api/health` on the admin port returns HTTP 200
   when the service is healthy. The Dockerfile `HEALTHCHECK` depends on this
   exact path.
2. **API paths and shapes** used by the script:
   - `POST /api/setup` with `{name, email, password}` creates the first admin
   - `POST /api/tokens` with `{identity, secret}` returns `{token}`
   - `POST /api/proxy-hosts` creates a host and returns its `id`;
     `POST /api/proxy-hosts/{id}/disable` disables it;
     `DELETE /api/proxy-hosts/{id}` removes it
   - `POST /api/access-lists` with `clients: [{address, directive}]` creates
     an access list and returns its `id`; a host references it via
     `access_list_id`; `DELETE /api/access-lists/{id}` removes it
3. **Binary name**: the server crate produces a binary named
   `pingora-proxy-manager` (the Dockerfile copies exactly that artifact).
4. **Frontend build output**: `npm run build` in `web/` emits static files
   into `web/dist`, which the image serves from `/app/frontend`
   (`PPM_WEB_DIR`).
5. **Volume ownership**: the runtime image runs as uid 10001; the host
   directories `./data` and `./letsencrypt` must be writable by that uid
   (see the header of `docker-compose.yml` for the fallback).

## Not covered here

- ACME issuance end-to-end needs a public domain and the Let's Encrypt
  staging environment; its verification scenarios are specified in
  ACME.md section 12 and run manually on the test server.
- WebSocket handshake and load/performance checks are out of scope for this
  script (the test server is deliberately weak; numbers from it would not
  be meaningful).
