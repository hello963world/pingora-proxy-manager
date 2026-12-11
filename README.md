# Pingora Proxy Manager


Pingora Proxy Manager is a reverse proxy management platform built on
[Pingora](https://github.com/cloudflare/pingora), Cloudflare's Rust framework
for programmable network services. It gives you a complete admin panel to
route domains to your services, terminate TLS, and manage certificates —
with no config files to write by hand.

The data plane is pure Pingora: routes and certificates live in memory and
are swapped atomically, so changes apply instantly with no restart and no
dropped connections.

## Status — Phase 1

Implemented and working today:

- Full control-plane API: setup, login/JWT auth, dashboard, users, audit log,
  settings, and CRUD + enable/disable toggle for proxy hosts, redirection
  hosts, 404 (dead) hosts, streams, certificates and access lists
- Pingora data plane driven by a live in-memory snapshot: host routing,
  per-SNI TLS termination from a dynamic certificate store, Force SSL
  redirects, HSTS, WebSocket proxying, common-exploit blocking, custom
  locations (longest-prefix match), and access lists (IP allow/deny +
  HTTP Basic Auth)
- Admin panel with all pages wired to the API (see Architecture)
- Custom certificate upload: PEM is validated, stored under `/data/certs`,
  and private keys are never returned by the API

Also implemented and verified live on a test server (2026-12-11):

- **ACME / Let's Encrypt issuance** — real issuance over HTTP-01 with a
  background queue, automatic renewal scheduling (30-day window), and
  publish-to-data-plane without a restart. Design contract in `ACME.md`.
  Set `PPM_ACME_EMAIL` to enable; `PPM_ACME_STAGING=1` selects the
  staging directory.
- **Streams (TCP)** — Layer-4 listeners are reconciled from the panel
  state every 5 seconds: creating a stream opens its listener without a
  restart, disabling it drains and closes it. UDP and TLS-terminated
  streams are explicitly not supported yet.

Verification: 55 Rust unit tests and a 31-check integration suite pass
against the deployed container.

## Features

- Admin panel (port 81) for managing proxy hosts, redirections, 404 hosts and streams
- Dynamic host routing with per-SNI TLS termination (BoringSSL, HTTP/2)
- Custom uploaded TLS certificates, published to the data plane without a restart
- Access lists: IP allow/deny rules and HTTP Basic Authentication per host
- Force SSL, HSTS, WebSocket support and common-exploit blocking per host
- User management with roles, JWT authentication and an audit log
- Single Rust binary: Pingora data plane (80/443) + axum control-plane API (81)
- React 19 admin interface with full RTL (Persian) and English locales
- Ships as one Docker image; all state in a single `/data` volume

## Versions

The project always tracks the latest stable releases. Current pins
(resolved versions from `server/Cargo.lock` and `web/package.json`):

| Component | Version |
|---|---|
| Rust (toolchain, pinned in the `Dockerfile`) | 1.100.1 |
| Pingora | 0.9.1 |
| axum | 0.8.9 |
| tokio | 1.54.1 |
| rusqlite (bundled SQLite) | 0.44.0 |
| jsonwebtoken | 12.0.0 |
| bcrypt | 0.19.3 |
| React / React DOM | 19.3.1 |
| Vite | 8.4.2 |
| TypeScript | 7.0.2 |
| react-router-dom | 7.18.7 |
| Tabler (`@tabler/core`) | 1.8.2 |

## Frontends

Two independent admin frontends ship in this repo. Both talk to the same
`/api` control plane and support the same 10 locales; they differ only in
stack and design.

| Frontend | Stack | Design |
|---|---|---|
| `web/` (default) | React 19, TypeScript, Vite; coss components on Base UI + Tailwind | Cloudflare palette on the coss design system |
| `web2/` (alternative) | Astro 5.18.2 + `@astrojs/react` 4.4.2, React 19 | Cloudflare dashboard look — hand-written CSS tokens, no Tailwind/Base UI |

`web2/` mirrors the cloudflare.com architecture: a static Astro shell
(`web2/src/pages/index.astro`) mounts the whole panel as a single React
island; the panel code lives in `web2/src/panel/`, with the design tokens
in `web2/src/panel/cf.css` (primary blue `#0051C3`).

The Docker image ships **`web/`** — the binary serves it via
`PPM_WEB_DIR=/app/frontend`. `web2/` is built and hosted separately; see
`DEPLOY.md` for the live preview setup.

Build either frontend locally:

```bash
cd web  && npm ci && npm run build       # -> web/dist
cd web2 && npm install && npm run build  # -> web2/dist
```

## Build

There is **no Node.js stage in the Docker image**. The frontend is built
locally into `web/dist`, and the image contains only the Rust binary plus
that prebuilt `dist`:

```bash
# 1. Build the frontend locally (produces web/dist)
cd web
npm ci
npm run build
cd ..

# 2. Build the image (Rust stage + runtime stage with the prebuilt dist)
docker build -t pingora-proxy-manager:0.1.0 .

# 3. Run it
docker compose up -d
```

Host prerequisite for the compose setup: the runtime container runs as
uid 10001, so the bind-mounted directories must be writable by that uid
(one-time step), or use the `user: "0:0"` fallback noted in
`docker-compose.yml`:

```bash
mkdir -p data letsencrypt
sudo chown 10001:10001 data letsencrypt
```

Then open the admin panel at `http://127.0.0.1:81` and complete the setup
wizard to create the first administrator account. Port 81 is bound to
localhost only by default — reach it from elsewhere through an SSH tunnel
or a VPN, never publicly.

### Integration tests

With a test instance running on the test ports (18080/18443/18081, see
`DEPLOY.md` and `tests/README.md`):

```bash
./tests/integration.sh                 # against 127.0.0.1
BASE=13.62.45.102 ./tests/integration.sh  # against the AWS test server
```

The script runs 10 end-to-end HTTP scenarios (health, setup, login, proxy
host lifecycle, unknown-host 404, HTTPS redirect, access-list deny,
disable behaviour, cleanup) and exits non-zero on any failure.

### Deployment

Production-style deployment on the dedicated AWS test server — local image
build, tarball transfer, `docker load`, resource-capped run, update and
rollback — is documented step by step in [DEPLOY.md](DEPLOY.md).

## Quick Setup

```yml
services:
  app:
    image: 'pingora-proxy-manager:0.1.0'
    restart: unless-stopped
    ports:
      - '80:80'   # Public HTTP
      - '443:443' # Public HTTPS
      - '127.0.0.1:81:81' # Admin panel (local only by default)
    volumes:
      - ./data:/data
      - ./letsencrypt:/etc/letsencrypt
    logging:
      options:
        max-size: '10m'
        max-file: '3'
```

```bash
docker compose up -d
```

## Architecture

| Layer | Technology |
|---|---|
| Data plane | Pingora 0.9.1 (Rust, BoringSSL), in-memory route/cert snapshots |
| Control plane | Rust, axum 0.8.9, SQLite (`/data/database.sqlite`) |
| Frontend (default, in the image) | React 19, TypeScript, Vite, coss/Base UI (`web/`) |
| Frontend (alternative) | Astro 5.18.2 + React 19 islands (`web2/`) |
| Certificates | Custom upload today; built-in ACME client (HTTP-01 first, DNS-01 later) and auto-renewal scheduler are designed in `ACME.md` and land with the ACME wave |

## Roadmap — planned, not yet implemented

Pingora's programmability makes the following possible. None of these are
in the current build; they are scheduled for Phase 2 and Phase 3.

| # | Planned capability | Basis in Pingora | Phase |
|---|---|---|---|
| A1 | Per-host multi-upstream load balancing (round-robin / least-connections / consistent hashing) with active health checks and automatic failover/retry | `pingora-load-balancing` + retry hooks in `ProxyHttp` | 2 |
| A2 | Per-host edge HTTP caching with TTL and panel-driven purge | `pingora-cache` | 2 |
| A3 | Per-host and per-IP rate limiting in the data plane | `pingora-limits` | 3 |
| A4 | Live metrics: Prometheus / OpenTelemetry export plus per-host dashboard stats (RPS, latency, errors) | Native Pingora instrumentation | 2 |
| A5 | Weighted routing and canary releases (percentage traffic split between two destinations) | Programmable `upstream_peer` selection | 3 |
| A6 | Programmable Rust request/response filters instead of free-text config: header/path rules, GeoIP, lightweight WAF rules | Pingora request lifecycle filters | 2–3 |
| A7 | TLS upstreams with mTLS and destination SNI control | BoringSSL TLS client in Pingora | 3 |
| A8 | Native gRPC proxying | Built-in Pingora gRPC support | 3 |
| A9 | Zero-downtime graceful upgrade (binary swap without closing open connections) | Pingora graceful restart | 2 |
| A10 | HTTP/3 | Pingora upstream roadmap | Depends on upstream |

Also scheduled from the phase plan: ACME issuance (HTTP-01, then DNS-01)
with automatic renewal, stream (Layer-4) listeners, two-factor
authentication and fine-grained user permissions (Phase 2); PostgreSQL
support and backup/restore (Phase 3).

## Similar Projects

- [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager) —
  a similar proxy management panel, built on Nginx instead of Pingora.

## License

MIT — see `LICENSE`.
