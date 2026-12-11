# Pingora Proxy Manager

**Owner: Abolfazl Ghasemi** ([hello963world](https://github.com/hello963world))
Copyright (c) 2026 Abolfazl Ghasemi. All rights reserved.

Pingora Proxy Manager is a reverse proxy management platform built on
[Pingora](https://github.com/cloudflare/pingora), Cloudflare's Rust framework
for programmable network services. It gives you a complete admin panel to
route domains to your services, terminate TLS, and manage certificates —
with no config files to write by hand.

The data plane is pure Pingora: routes and certificates live in memory and
are swapped atomically, so changes apply instantly with no restart and no
dropped connections.

## Features

- Admin panel (port 81) for managing proxy hosts, redirections, 404 hosts and streams
- Dynamic host routing with per-SNI TLS termination (BoringSSL, HTTP/2)
- Free SSL certificates via built-in ACME (Let's Encrypt) with automatic renewal,
  plus support for custom uploaded certificates
- Access lists: IP allow/deny rules and HTTP Basic Authentication per host
- Force SSL, HSTS, WebSocket support and common-exploit blocking per host
- User management with roles, JWT authentication and an audit log
- Single Rust binary: Pingora data plane (80/443) + axum control-plane API (81)
- React 19 admin interface with full RTL (Persian) and English locales
- Ships as one Docker image; all state in a single `/data` volume

## Quick Setup

```yml
services:
  app:
    image: 'pingora-proxy-manager:latest'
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

Open the admin panel at `http://127.0.0.1:81` and complete the setup wizard
to create the first administrator account.

## Architecture

| Layer | Technology |
|---|---|
| Data plane | Pingora 0.9 (Rust, BoringSSL), in-memory route/cert snapshots |
| Control plane | Rust, axum, SQLite (`/data/database.sqlite`) |
| Frontend | React 19, TypeScript, Vite, Tabler |
| Certificates | Built-in ACME client (HTTP-01, DNS-01), auto-renewal scheduler |

## Similar Projects

- [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager) —
  a similar proxy management panel, built on Nginx instead of Pingora.

## License

MIT — see `LICENSE`. Copyright (c) 2026 Abolfazl Ghasemi.
