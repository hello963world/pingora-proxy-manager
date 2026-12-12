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
[CLI and MCP](#cli-and-mcp) ·
[Configuration](#configuration)

<img src="docs/assets/screenshots/dashboard.png" alt="Pingora Proxy Manager dashboard" width="920">

</div>

Pingora Proxy Manager routes domains to your services and terminates TLS,
managed entirely from a web panel — no config files to write or reload.
The data plane is [Pingora](https://github.com/cloudflare/pingora),
Cloudflare's Rust proxy framework: routes and certificates live in an
in-memory snapshot that is swapped atomically, so changes apply instantly
with no restart and no dropped connections.

Everything ships as a single binary in a single container: Pingora data
plane (80/443), axum admin API and React panel (81), SQLite state in one
`/data` volume.

## Features

| Area | What you get |
|---|---|
| **Proxy** | Proxy, redirection and 404 hosts; TCP streams; per-path locations; WebSocket; Force SSL and HSTS per host; common-exploit blocking; branded error pages for 19 status codes (English/Persian, suppressed behind the Cloudflare CDN where Cloudflare serves its own) |
| **Load balancing** | Multiple weighted upstreams per host — round-robin, weighted, least-connections, IP-hash — with passive failure marking, active health probes and failover |
| **Geo routing** | Country → upstream rules per host, backed by a GeoIP database that downloads and refreshes itself |
| **TLS** | Let's Encrypt via built-in ACME (HTTP-01, queued issuance, automatic renewal); custom certificate upload; Cloudflare Origin CA certificates issued and installed from the panel; per-SNI certificate store |
| **Panel domain** | Give the panel its own domain and it provisions the proxy host, certificate and HTTPS redirect itself |
| **Cloudflare** | DNS record management, zone settings (SSL mode, TLS, cache, speed), cache purge and cache settings, Origin CA — without opening the Cloudflare dashboard |
| **AI assistant** | In-panel chat with 9 built-in providers (OpenAI, Anthropic, Gemini, NVIDIA NIM, OpenRouter, DeepSeek, Groq, xAI, Mistral) plus custom endpoints; reads live panel state, proposes changes that apply only after you confirm in chat, navigates the panel on request, archives every conversation |
| **Operations** | Monitoring (host/container CPU, memory, disk, network, live charts), request-log monitor with filters and retention, performance test page (latency percentiles, TTFB, history), audit log, notifications with sound |
| **Security** | 30 live security checks with remediation; access lists (IP allow/deny + Basic Auth); TOTP two-factor authentication with recovery codes; SSRF guard on upstreams; role-based users |
| **Interfaces** | Web panel (English/Persian, light/dark), `ppm` CLI, MCP server with 72 tools, REST API |

<table>
  <tr>
    <td><img src="docs/assets/screenshots/monitoring.png" alt="Monitoring page"></td>
    <td><img src="docs/assets/screenshots/security-checks.png" alt="Security checks page"></td>
  </tr>
  <tr>
    <td align="center"><sub>Monitoring — host and container resources, live</sub></td>
    <td align="center"><sub>Security checks — 30 checks, evaluated live</sub></td>
  </tr>
</table>

## Architecture

```mermaid
flowchart LR
    client["Clients"] -->|"HTTP / HTTPS"| dp["Pingora data plane<br/>routes · TLS · load balancing<br/>geo routing · error pages"]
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
account and the GeoIP database also live under `/data` — back up that one
volume and you have backed up the whole installation.

## Quick start

The image is built from this repository (there is no registry image yet).
The frontend is built first; the Docker image contains only the Rust
binary and the prebuilt panel.

```bash
git clone https://github.com/hello963world/pingora-proxy-manager.git
cd pingora-proxy-manager

# 1. Build the panel frontend
cd web && npm ci && npm run build && cd ..

# 2. Build and start the container
docker compose up -d --build
```

The compose file binds the admin panel to localhost only. Open
`http://127.0.0.1:81`, create the first administrator account, then:

1. Point a domain's DNS at the server.
2. Add a proxy host for it in the panel.
3. Attach a Let's Encrypt certificate — issuance and renewal are automatic
   once `PPM_ACME_EMAIL` is set (see [Configuration](#configuration)).
4. Optionally set a **panel domain** in Settings so the panel itself is
   served over HTTPS.

Plain `docker run` works too:

```bash
docker build -t pingora-proxy-manager:0.1.0 .
docker run -d --name pingora-proxy-manager --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.0
```

## CLI and MCP

The `ppm` CLI covers the same API as the panel:

```bash
cd cli && cargo build --release        # binary: target/release/ppm

ppm login --email you@example.com      # full 2FA flow supported
ppm dashboard
ppm proxy-hosts create --domain app.example.com \
  --scheme http --host 127.0.0.1 --port 3000 --ssl-forced --websocket
ppm proxy-hosts list
ppm cloudflare dns list --zone example.com
ppm logs requests --status 5xx
ppm --json system                      # machine-readable output everywhere
```

`ppm mcp` starts an MCP server over stdio with 72 tools — hosts,
certificates, Cloudflare, logs, settings — so an MCP client can operate
the panel directly:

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

## Security notes

- Keep port 81 off the public internet: bind it to localhost (the compose
  default) or put the panel behind its own HTTPS panel domain.
- Upstreams are SSRF-guarded: loopback, private and link-local targets
  are rejected unless you explicitly allow private upstreams in Settings.
- Secrets never leave the server: Cloudflare tokens and AI provider keys
  are stored server-side and only ever shown masked.
- The AI assistant cannot change anything on its own — every write is a
  proposal you approve or reject in the chat, and every applied change
  lands in the audit log.
- Enable TOTP two-factor authentication for administrator accounts; the
  security checks page will keep reminding you until you do.

## Backup and upgrades

All state — database, certificates, ACME account, GeoIP database — lives
in the `/data` volume. Back it up as-is:

```bash
docker run --rm -v ppm-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/ppm-data.tgz -C /data .
```

Upgrading is rebuilding the image and recreating the container with the
same volume; the database migrates itself on boot.

## Documentation

Full documentation — installation, every panel page, Cloudflare, CLI, MCP
and the REST API, in English and Persian:

**https://hello963world.github.io/pingora-proxy-manager/**

Design contracts that live in this repository: [ACME.md](ACME.md) (issuance
and renewal), [DEPLOY.md](DEPLOY.md) (deployment runbook).

## Development

```bash
cd server && source build-env.sh && cargo test   # 146 tests
cd web && npm ci && npm run build                # panel frontend
cd cli && cargo build --release                  # ppm CLI + MCP server
./tests/integration.sh                           # end-to-end HTTP scenarios
```

## Similar projects

- [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager) — a similar proxy management panel, built on Nginx instead of Pingora.

## License

[MIT](LICENSE)
