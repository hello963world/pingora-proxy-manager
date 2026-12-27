# syntax=docker/dockerfile:1
# Pingora Proxy Manager — single image, single Rust binary.
#
# Layout contract (project-wide, see KICKOFF.md):
#   server/  Rust binary: Pingora data plane on 80/443 + axum admin API on 81
#   web/     React/Vite frontend. The frontend is built LOCALLY and
#            separately (npm build, outside Docker); this Dockerfile only
#            copies the ready-made web/dist into the image. There is no
#            Node stage in this image on purpose (owner decision).
#   /data    PPM_DATA_DIR (SQLite DB, ACME account, certificates,
#            encryption key). In production this is the named Docker
#            volume "ppm-data" (see docker-compose.yml) — no host
#            directory permissions need preparing.
#
# The published release images (releases/, still 0.1.0) and this
# Dockerfile share one runtime lineage: ubuntu:24.04. install.sh
# builds this Dockerfile from the checkout and tags the result
# pingora-proxy-manager:0.1.6, which docker-compose.yml then runs.
#
# Before building the image, make sure web/dist exists and is fresh
# (the integration wave guarantees this).

# ---------------------------------------------------------------------------
# Stage 1 — server: build the Rust binary (Pingora + BoringSSL)
# ---------------------------------------------------------------------------
# Pinned toolchain (latest stable Rust). BoringSSL (pingora `boringssl`
# feature) needs a C/C++ toolchain, cmake, perl, Go and libclang at build
# time — same dependency set already proven by the pingora-edge image.
# The binary is built against bookworm's glibc and runs on ubuntu:24.04's
# newer glibc (forward compatible).
FROM rust:1.100.1-slim-bookworm AS server
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      gcc g++ make cmake perl pkg-config clang libclang-dev golang-go git ca-certificates \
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
# Stage 2 — runtime: binary + prebuilt frontend dist only
# ---------------------------------------------------------------------------
FROM ubuntu:24.04 AS runtime
# curl is required by the HEALTHCHECK below; libcap2-bin provides setcap;
# tar is used by install.sh for volume backup/restore via
# `docker run --entrypoint tar pingora-proxy-manager:0.1.6`.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl libcap2-bin tar \
 && rm -rf /var/lib/apt/lists/*

# Non-root runtime user.
# Ports 80/443 are privileged (<1024), so a plain non-root process cannot
# bind them. Instead of running as root, the binary gets the
# CAP_NET_BIND_SERVICE file capability (setcap below), which grants exactly
# the bind permission and nothing else.
# /data is the named volume "ppm-data"; Docker seeds a fresh named volume
# with this directory's ownership, so uid 10001 can write from first boot.
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin ppm \
 && mkdir -p /app/frontend /data \
 && chown -R ppm:ppm /data

WORKDIR /app
COPY --from=server /out-binary /app/pingora-proxy-manager
# Frontend: prebuilt locally with npm (see header note) — no Node in Docker.
COPY web/dist /app/frontend
# /app stays root-owned and read-only for the runtime user: a compromised
# process must not be able to replace its own binary or frontend. Only
# /data (the volume) is writable by ppm. The setcap file capability is
# what lets the non-root binary bind 80/443. Frontend files must stay
# world-readable (a+rX): the dist is built locally and may arrive with
# restrictive modes (440 root:root made the panel 404 on 2026-12-26).
RUN setcap 'cap_net_bind_service=+ep' /app/pingora-proxy-manager \
 && chown -R root:root /app \
 && chmod -R a-w /app \
 && chmod -R a+rX /app/frontend \
 && chmod 0555 /app/pingora-proxy-manager

ENV PPM_DATA_DIR=/data \
    PPM_WEB_DIR=/app/frontend \
    RUST_LOG=info

USER ppm
EXPOSE 80 81 443

# GET /api/health on the admin port returns HTTP 200 when healthy. When a
# secret panel path is configured the panel (health included) is served
# under /<PPM_PANEL_SECRET_PATH>, so the check prefixes it when set.
# The \$ escapes stop the Docker builder from expanding the variables at
# build time; the shell inside the container expands them at run time.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:81\${PPM_PANEL_SECRET_PATH:+/\$PPM_PANEL_SECRET_PATH}/api/health" || exit 1

ENTRYPOINT ["/app/pingora-proxy-manager"]
