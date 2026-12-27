#!/bin/sh
# Pingora Proxy Manager — one-command installer.
#
#   curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
#
# Optional: PPM_ACME_EMAIL=you@example.com (Let's Encrypt account email),
#           PPM_INSTALL_DIR=/opt/pingora-proxy-manager (clone target).
# Flags:    --dry-run     print every command instead of running it.
#           --from-source accepted for compatibility (source build is
#                         the only installer path; see below).
#
# What it does: checks Docker, clones the repository (unless run inside a
# checkout — an existing checkout's origin remote is verified against
# the official repository before anything is built from it), builds
# the web panel with `npm ci` (lockfile-exact), generates a random
# one-time setup token on a fresh install, builds the image
# pingora-proxy-manager:0.1.3 from this checkout, starts it via
# docker-compose.yml (which references that exact tag with
# pull_policy: never and has no build: section), and waits for the
# panel to answer. Re-running after `git pull` is the upgrade path:
# the image is rebuilt and the container recreated on the same
# ppm-data volume. (Prebuilt release tarballs in releases/ are
# still 0.1.0 and are NOT used by this installer.)
set -eu

REPO_URL="https://github.com/hello963world/pingora-proxy-manager.git"
INSTALL_DIR="${PPM_INSTALL_DIR:-pingora-proxy-manager}"
DRY_RUN="${PPM_DRY_RUN:-0}"
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --from-source) ;; # the only path; accepted for compatibility
        *) printf 'error: unknown flag: %s\n' "$arg" >&2; exit 1 ;;
    esac
done

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
run() {
    if [ "$DRY_RUN" = "1" ]; then
        printf '  [dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

# --- prerequisites ---------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
    [ "$DRY_RUN" = "1" ] || die "Docker is not installed. Install it first: https://docs.docker.com/get-docker/"
    say "Docker not found — dry-run continues with assumed commands"
fi
if docker compose version >/dev/null 2>&1; then
    COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE="docker-compose"
elif [ "$DRY_RUN" = "1" ]; then
    COMPOSE="docker compose"
else
    die "Docker Compose is not available. Install the Compose plugin: https://docs.docker.com/compose/install/"
fi
# shellcheck disable=SC2086
run $COMPOSE version >/dev/null

# --- source tree -----------------------------------------------------------
if [ -f docker-compose.yml ] && [ -d web ]; then
    say "Using the current checkout: $(pwd)"
elif [ -f "$INSTALL_DIR/docker-compose.yml" ]; then
    say "Using existing checkout: $INSTALL_DIR"
    cd "$INSTALL_DIR"
else
    command -v git >/dev/null 2>&1 || die "git is not installed (needed to clone $REPO_URL)."
    say "Cloning $REPO_URL into $INSTALL_DIR"
    run git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
    [ "$DRY_RUN" = "1" ] || cd "$INSTALL_DIR"
fi

# --- verify checkout provenance -------------------------------------------
# Building and running code from an existing directory is only safe if
# it really is this project: require a git checkout whose origin is the
# official repository. (A fresh clone above trivially satisfies this;
# a piped `curl | sh` run inside some other project's directory, or a
# checkout with a swapped remote, is refused.)
if [ "$DRY_RUN" != "1" ]; then
    if [ ! -d .git ]; then
        die "not a git checkout: $(pwd) — refusing to build from an unverified directory. Clone $REPO_URL or run the installer from a clean directory."
    fi
    ORIGIN_URL="$(git remote get-url origin 2>/dev/null || true)"
    case "$ORIGIN_URL" in
        "$REPO_URL"|"${REPO_URL%.git}"|"git@github.com:hello963world/pingora-proxy-manager.git"|"ssh://git@github.com/hello963world/pingora-proxy-manager.git")
            say "Verified checkout origin: $ORIGIN_URL" ;;
        *)
            die "checkout origin '$ORIGIN_URL' is not the official repository ($REPO_URL) — refusing to build. Fix the remote or clone fresh." ;;
    esac
fi

# --- panel frontend --------------------------------------------------------
# The Docker image ships the prebuilt panel, so build web/dist first.
# Local Node if present; otherwise a throwaway Node container — the only
# hard requirement for the whole install is Docker itself.
say "Building the web panel"
if command -v npm >/dev/null 2>&1; then
    run sh -c 'cd web && npm ci && npm run build'
else
    say "npm not found — building the panel in a Node container"
    run docker run --rm \
        --user "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_cache=/tmp/.npm \
        -v "$(pwd)/web:/app" -w /app node:22-alpine \
        sh -c 'npm ci && npm run build'
fi

# --- build and start -------------------------------------------------------
say "Building image pingora-proxy-manager:0.1.3 from source"
run docker build -t pingora-proxy-manager:0.1.3 .
# Fresh install: gate first-admin setup behind a random one-time
# token so whoever reaches the panel first cannot claim it. An
# operator-provided PPM_SETUP_TOKEN wins; on upgrade (volume already
# exists / admin already created) a generated token is harmless
# because setup is refused once a user exists.
GENERATED_SETUP_TOKEN=""
if [ -z "${PPM_SETUP_TOKEN:-}" ]; then
    if command -v openssl >/dev/null 2>&1; then
        GENERATED_SETUP_TOKEN="$(openssl rand -hex 24)"
    else
        GENERATED_SETUP_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    PPM_SETUP_TOKEN="$GENERATED_SETUP_TOKEN"
    export PPM_SETUP_TOKEN
fi
say "Starting Pingora Proxy Manager"
# shellcheck disable=SC2086
run $COMPOSE up -d

# --- wait for the panel ----------------------------------------------------
if [ "$DRY_RUN" != "1" ]; then
    # With a secret panel path the health endpoint lives under it.
    HEALTH_URL="http://127.0.0.1:81${PPM_PANEL_SECRET_PATH:+/$PPM_PANEL_SECRET_PATH}/api/health"
    say "Waiting for the panel on http://127.0.0.1:81"
    tries=0
    until curl -fsS "$HEALTH_URL" >/dev/null 2>&1 \
       || wget -qO- "$HEALTH_URL" >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -ge 30 ] && die "panel did not answer within 60s — check: $COMPOSE logs"
        sleep 2
    done
fi

cat <<EOF

Pingora Proxy Manager is running.

  Panel:  http://127.0.0.1:81   (bound to localhost only)
          On a remote server, tunnel first:  ssh -L 81:127.0.0.1:81 <server>

  Next:   1. Open the panel and create the first administrator account
             (enter the setup token below when the form asks for it).
          2. Point a domain's DNS at this server.
          3. Add a proxy host for it and attach a Let's Encrypt certificate.
          4. Set a panel domain in Settings to serve the panel over HTTPS.
EOF
if [ -n "$GENERATED_SETUP_TOKEN" ] && [ "$DRY_RUN" != "1" ]; then
    cat <<EOF

  Setup token (generated, shown once — required to create the first
  administrator; keep it until setup is done, then it is useless):

      $GENERATED_SETUP_TOKEN
EOF
fi
if [ -z "${PPM_ACME_EMAIL:-}" ]; then
    cat <<EOF

  Note:   PPM_ACME_EMAIL is not set, so Let's Encrypt issuance is disabled.
          Enable it with:  PPM_ACME_EMAIL=you@example.com $COMPOSE up -d
EOF
fi
cat <<EOF

  Data:   named volume "ppm-data" (database, certificates, GeoIP database).
  Update: git pull && ./install.sh
EOF
