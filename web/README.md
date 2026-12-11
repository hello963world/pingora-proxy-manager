# Pingora Proxy Manager — Web Panel

Copyright (c) 2026 Abolfazl Ghasemi (hello963world). All rights reserved.

The web administration panel of **Pingora Proxy Manager**, an independent
project owned and developed by Abolfazl Ghasemi. It provides a full management
UI for the Pingora-based reverse proxy: proxy / redirection / 404 hosts,
streams, certificates, access lists, users, audit log, logs and settings.

## Stack

- React 19 + TypeScript + Vite
- Tabler UI (`@tabler/core`, `@tabler/icons-react`)
- react-router-dom
- i18n built in from day one: Persian (default, full RTL) and English (LTR),
  IRANSans font stack

## Develop

```bash
npm install
npm run dev     # Vite dev server; /api is proxied to http://127.0.0.1:81
npm run build   # tsc --noEmit && vite build
```

## API contract

Base path `/api`, Bearer JWT stored in `localStorage`. Resources:
`setup`, `auth/login`, `auth/me`, `dashboard`, `proxy-hosts`,
`redirection-hosts`, `dead-hosts`, `streams`, `certificates`,
`access-lists`, `users`, `audit-log`, `settings` — CRUD plus
`POST /:id/toggle`.

## Similar projects

- Nginx Proxy Manager — a similar reverse-proxy management panel.
- Caddy — a web server with automatic HTTPS.
- Traefik — a cloud-native reverse proxy and load balancer.
