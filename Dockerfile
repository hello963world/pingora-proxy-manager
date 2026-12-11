# syntax=docker/dockerfile:1
# Pingora Proxy Manager — single image, single Rust binary.
#
# Layout contract (project-wide, see KICKOFF.md):
#   server/  Rust binary: Pingora data plane on 80/443 + axum admin API on 81
#   web/     React/Vite frontend, build output copied to /app/frontend
#   /data                PPM_DATA_DIR (SQLite DB, ACME account, certificates)
#   /etc/letsencrypt     certificate mirror volume (standard certbot layout)
#
# Build is LOCAL ONLY (owner rule): the test server never builds, it only
# receives the finished image as a tarball and runs `docker load`.

# ---------------------------------------------------------------------------
# Stage 1 — web: build the static frontend
# ---------------------------------------------------------------------------
FROM node:24-alpine AS web
WORKDIR /web
# Dependency layer first so source-only changes do not bust the npm cache.
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
# Vite production build; output must land in /web/dist (frontend contract).
RUN npm run build

# ---------------------------------------------------------------------------
# Stage 2 — server: build the Rust binary (Pingora + BoringSSL)
# ---------------------------------------------------------------------------
# Pinned toolchain. BoringSSL (pingora `boringssl` feature) needs a C/C++
# toolchain, cmake, perl and libclang at build time — same dependency set
# already proven by the pingora-edge image on this project.
FROM rust:1.93.0-slim-bookworm AS server
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gcc g++ make cmake perl pkg-config clang libclang-dev git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY server/Cargo.toml server/Cargo.lock ./
COPY server/src ./src
# Cache mounts keep the registry and target dir between local rebuilds.
# The target dir is a cache mount, so the binary is copied OUT of it in the
# same RUN step, otherwise the final COPY --from would not see it.
# Binary name contract: the server crate must produce `pingora-proxy-manager`
# (package/bin name in server/Cargo.toml). Adjust this one line if it changes.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked \
 && cp /build/target/release/pingora-proxy-manager /out-binary

# ---------------------------------------------------------------------------
# Stage 3 — runtime: binary + frontend dist only
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime
# curl is required by the HEALTHCHECK below; libcap2-bin provides setcap.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl libcap2-bin \
 && rm -rf /var/lib/apt/lists/*

# Non-root runtime user.
# Ports 80/443 are privileged (<1024), so a plain non-root process cannot
# bind them. Instead of running as root, the binary gets the
# CAP_NET_BIND_SERVICE file capability (setcap below), which grants exactly
# the bind permission and nothing else.
# Known integration point: the bind-mounted host directories ./data and
# ./letsencrypt must be writable by uid 10001 on the host
# (one-time `chown 10001:10001 data letsencrypt`), or set
# `user: "0:0"` on the compose service to fall back to running as root.
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin ppm \
 && mkdir -p /app/frontend /data /etc/letsencrypt \
 && chown -R ppm:ppm /data /etc/letsencrypt

WORKDIR /app
COPY --from=server /out-binary /app/pingora-proxy-manager
COPY --from=web /web/dist /app/frontend
RUN setcap 'cap_net_bind_service=+ep' /app/pingora-proxy-manager \
 && chown -R ppm:ppm /app

ENV PPM_DATA_DIR=/data \
    PPM_WEB_DIR=/app/frontend \
    RUST_LOG=info

USER ppm
EXPOSE 80 81 443

# Assumption (registered in tests/README.md): the API exposes
# GET /api/health on the admin port returning HTTP 200 when healthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:81/api/health || exit 1

ENTRYPOINT ["/app/pingora-proxy-manager"]
