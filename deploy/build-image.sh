#!/usr/bin/env bash
# Pingora Proxy Manager — local, daemon-less image build.
#
# This host has no Docker daemon and cannot run containers, so the image
# is assembled without one (the owner's proven pattern from earlier
# projects):
#
#   1. cargo build --release          (Rust binary, local toolchain)
#   2. npm run build                  (only when web/dist is stale)
#   2b. precompress                   (.gz/.br siblings for the staged
#                                      dist text assets; the server
#                                      negotiates them via Accept-Encoding)
#   3. crane append                   (layer with binary + dist on top of
#                                      ubuntu:24.04 -> tarball; base must match host glibc 2.39)
#   4. python3 config rewrite         (User/Entrypoint/Env/ExposedPorts
#                                      in the tarball's image config)
#
# Output: deploy/ppm-image.tar  (load with `docker load` — see
# deploy/deploy-test.sh). The test server NEVER builds; it only loads.
#
# Usage:
#   deploy/build-image.sh           full build + assemble (amd64)
#   deploy/build-image.sh arm64     cross-build + assemble linux/arm64
#                                   (cargo-zigbuild + zig, no apt;
#                                   output deploy/ppm-image-arm64.tar)
#   deploy/build-image.sh --check   prerequisite check only (dry run:
#                                   verifies tools/paths, builds nothing)
#
# DEVIATIONS from the Dockerfile build (explicit, by construction):
#   * debian:bookworm-slim ships no curl / ca-certificates / libcap2-bin,
#     and crane assembly cannot apt-install. Therefore the assembled
#     image has NO HEALTHCHECK (the Dockerfile's curl probe cannot run);
#     deploy-test.sh polls GET /api/health from the host instead.
#     ca-certificates is likewise absent — server-side TLS (BoringSSL)
#     does not need it; revisit when the ACME phase lands.
#   * The runtime user is the numeric "10001:10001" (the Dockerfile
#     creates the named user `ppm` with the same uid/gid; the assembled
#     image has no /etc/passwd entry, which is functionally equivalent
#     for this binary).
#   * setcap: applied to the staged binary when the host permits it and
#     carried in the layer via the security.capability xattr. If the
#     xattr does not survive, deploy-test.sh grants the same capability
#     at run time with --cap-add=NET_BIND_SERVICE, so port 80/443
#     binding works either way.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVER_DIR="$PROJECT_ROOT/server"
WEB_DIR="$PROJECT_ROOT/web"
IMAGE_TAG="pingora-proxy-manager:0.1.2"
BASE_IMAGE="ubuntu:24.04"
CRANE="${CRANE:-$HOME/workspace/tools/crane}"

# Architecture: amd64 (default, native) or arm64 (cross via cargo-zigbuild
# + zig cc wrappers in ~/workspace/tools; glibc pinned to 2.39 to match
# the ubuntu:24.04 base). Usage: build-image.sh [amd64|arm64] [--check]
ARCH="amd64"
for arg in "$@"; do
  case "$arg" in
    amd64|arm64) ARCH="$arg" ;;
    --check) ;;
    *) echo "unknown argument: $arg (expected amd64|arm64|--check)" >&2; exit 2 ;;
  esac
done
if [ "$ARCH" = "arm64" ]; then
  PLATFORM="linux/arm64"
  OUT_TAR="$SCRIPT_DIR/ppm-image-arm64.tar"
else
  PLATFORM="linux/amd64"
  OUT_TAR="$SCRIPT_DIR/ppm-image.tar"
fi

# --- build environment -----------------------------------------------------
# Single source of truth: server/build-env.sh (cargo home, Go, libclang,
# TMPDIR on workspace — /tmp is a 512MB tmpfs and breaks BoringSSL).
if [ -f "$SERVER_DIR/build-env.sh" ]; then
  # shellcheck disable=SC1091
  . "$SERVER_DIR/build-env.sh"
else
  export CARGO_HOME="$SERVER_DIR/.cargo-home"
  export PATH="$HOME/.cargo/bin:$HOME/workspace/tools/go/bin:$PATH"
  export LIBCLANG_PATH="$HOME/workspace/tools/llvm18/root/usr/lib/llvm-18/lib"
  export LD_LIBRARY_PATH="$HOME/workspace/tools/llvm18/root/usr/lib/llvm-18/lib"
  export BINDGEN_EXTRA_CLANG_ARGS="-resource-dir $HOME/workspace/tools/llvm18/root/usr/lib/llvm-18/lib/clang/18"
  export TMPDIR="$SERVER_DIR/.tmp"
  mkdir -p "$TMPDIR"
fi
[ -x "$CRANE" ] || CRANE="$(command -v crane || true)"

check_prereqs() {
  local fail=0
  for tool in cargo rustc go python3 tar npm; do
    if command -v "$tool" >/dev/null 2>&1; then
      echo "ok   $tool -> $(command -v "$tool")"
    else
      echo "MISS $tool"; fail=1
    fi
  done
  if [ -n "${CRANE:-}" ] && [ -x "$CRANE" ]; then
    echo "ok   crane -> $CRANE"
  else
    echo "MISS crane (expected at ~/workspace/tools/crane)"; fail=1
  fi
  [ -d "$LIBCLANG_PATH" ] && echo "ok   libclang -> $LIBCLANG_PATH" \
    || { echo "MISS libclang dir: $LIBCLANG_PATH"; fail=1; }
  [ -f "$SERVER_DIR/Cargo.toml" ] && echo "ok   server crate present" \
    || { echo "MISS $SERVER_DIR/Cargo.toml"; fail=1; }
  [ -f "$WEB_DIR/package.json" ] && echo "ok   web project present" \
    || { echo "MISS $WEB_DIR/package.json"; fail=1; }
  [ "$fail" -eq 0 ] && echo "CHECK PASSED" || echo "CHECK FAILED"
  return "$fail"
}

for arg in "$@"; do
  if [ "$arg" = "--check" ]; then
    check_prereqs
    exit $?
  fi
done

check_prereqs >/dev/null

# --- 1. Rust release binary -------------------------------------------------
if [ "$ARCH" = "arm64" ]; then
  echo "== cargo zigbuild --release (aarch64, glibc 2.39) =="
  export PATH="$HOME/workspace/tools/bin:$HOME/workspace/tools:$PATH"
  # Do NOT set CC/CXX/AR to the zig-*-aarch64 wrappers here: cc-rs then
  # passes --target=aarch64-unknown-linux-gnu, which zig rejects
  # (UnknownOperatingSystem). cargo-zigbuild generates its own correct
  # wrappers. Proven on the arm64 build, 2026-12-12.
  unset CC_aarch64_unknown_linux_gnu CXX_aarch64_unknown_linux_gnu \
        AR_aarch64_unknown_linux_gnu
  export BINDGEN_EXTRA_CLANG_ARGS="${BINDGEN_EXTRA_CLANG_ARGS:-} --target=aarch64-linux-gnu"
  (cd "$SERVER_DIR" && cargo-zigbuild zigbuild --release --locked \
     --target aarch64-unknown-linux-gnu.2.39)
  BINARY="$SERVER_DIR/target/aarch64-unknown-linux-gnu/release/pingora-proxy-manager"
else
  echo "== cargo build --release =="
  (cd "$SERVER_DIR" && cargo build --release --locked)
  BINARY="$SERVER_DIR/target/release/pingora-proxy-manager"
fi
[ -x "$BINARY" ] || { echo "binary missing after build: $BINARY" >&2; exit 1; }

# --- 2. Frontend dist (rebuild only when stale) -----------------------------
DIST_INDEX="$WEB_DIR/dist/index.html"
stale=0
[ -f "$DIST_INDEX" ] || stale=1
if [ "$stale" -eq 0 ]; then
  # Any source/config file newer than the built index means dist is stale.
  if find "$WEB_DIR/src" "$WEB_DIR/public" \
         "$WEB_DIR/index.html" "$WEB_DIR/package.json" \
         "$WEB_DIR/package-lock.json" "$WEB_DIR/vite.config.ts" \
         "$WEB_DIR/tsconfig.json" \
         -newer "$DIST_INDEX" -print -quit 2>/dev/null | grep -q .; then
    stale=1
  fi
fi
if [ "$stale" -eq 1 ]; then
  echo "== web/dist stale or missing: npm run build =="
  (cd "$WEB_DIR" && { [ -d node_modules ] || npm ci; } && npm run build)
else
  echo "== web/dist is fresh, skipping npm build =="
fi
[ -f "$DIST_INDEX" ] || { echo "web/dist still missing after build" >&2; exit 1; }

# --- 3. Stage the image layer ------------------------------------------------
# Staging lives in the workspace, not /tmp (512MB tmpfs).
STAGE="$(mktemp -d "$SCRIPT_DIR/.staging.XXXXXX")"
RAW_TAR="$SCRIPT_DIR/.ppm-image-raw-$ARCH.tar"
cleanup() { rm -rf "$STAGE" "$RAW_TAR"; }
trap cleanup EXIT

mkdir -p "$STAGE/app/frontend" "$STAGE/data" "$STAGE/etc/letsencrypt" "$STAGE/etc/ssl/certs"
# CA bundle: the crane-assembled base ships no ca-certificates, and the
# ACME client (rustls) loads roots from the system store — without this
# file issuance fails with "No CA certificates were loaded from the
# system" (found live on the test server, 2026-12-11).
cp /etc/ssl/certs/ca-certificates.crt "$STAGE/etc/ssl/certs/ca-certificates.crt"
cp "$BINARY" "$STAGE/app/pingora-proxy-manager"
chmod 755 "$STAGE/app/pingora-proxy-manager"
cp -r "$WEB_DIR/dist/." "$STAGE/app/frontend/"
chmod -R a+rX "$STAGE/app/frontend"  # panel uid 10001 must read index.html

# --- 3b. Precompressed variants for the staged frontend ----------------------
# The server (api.rs static_fallback) serves <file>.br / <file>.gz when
# the client accepts them, with the original Content-Type. Generate the
# siblings here, in the staged copy only (web/dist itself stays clean).
# Robustness rule: a missing compressor warns and skips — never fails
# the build.
echo "== precompressing staged frontend assets (.gz/.br) =="
HAVE_GZIP=0
command -v gzip >/dev/null 2>&1 && HAVE_GZIP=1
[ "$HAVE_GZIP" -eq 1 ] || echo "== WARN: gzip not found; .gz variants skipped =="
BR_TOOL=""
if command -v brotli >/dev/null 2>&1; then
  BR_TOOL="brotli"
elif python3 -c 'import brotli' >/dev/null 2>&1; then
  BR_TOOL="python"
else
  echo "== WARN: no brotli (binary or python3 module); .br variants skipped =="
fi
br_python() {
  python3 -c '
import brotli, sys
src = sys.argv[1]
with open(src, "rb") as fh:
    data = fh.read()
with open(src + ".br", "wb") as fh:
    fh.write(brotli.compress(data, quality=11))
' "$1"
}
find "$STAGE/app/frontend" -type f \
     \( -name '*.js' -o -name '*.css' -o -name '*.html' -o -name '*.svg' \) -print0 \
  | while IFS= read -r -d '' f; do
      if [ "$HAVE_GZIP" -eq 1 ]; then
        gzip -9 -kf "$f" || echo "== WARN: gzip failed for $f =="
      fi
      case "$BR_TOOL" in
        brotli) brotli -k -q 11 -f "$f" || echo "== WARN: brotli failed for $f ==" ;;
        python) br_python "$f" || echo "== WARN: python brotli failed for $f ==" ;;
      esac
    done

# File capability for binding 80/443 as uid 10001 (see header note).
if command -v setcap >/dev/null 2>&1 \
   && setcap 'cap_net_bind_service=+ep' "$STAGE/app/pingora-proxy-manager" 2>/dev/null; then
  echo "== setcap applied to staged binary =="
else
  echo "== WARN: setcap not applied (host denied or tool missing);" \
       "deploy-test.sh covers this with --cap-add=NET_BIND_SERVICE =="
fi

LAYER_TAR="$STAGE/layer.tar"
# All payload entries are recorded as uid/gid 10001 (ppm) like the
# Dockerfile's chown; parents the layer does not name (e.g. /etc) keep
# the base image's root ownership.
tar --sort=name --numeric-owner --owner=10001 --group=10001 \
    --xattrs --xattrs-include='*' \
    -cf "$LAYER_TAR" -C "$STAGE" app data etc

# --- 4. Append layer onto the base image -------------------------------------
echo "== crane append ($BASE_IMAGE + layer) =="
"$CRANE" append \
  --platform "$PLATFORM" \
  --base "$BASE_IMAGE" \
  --new_layer "$LAYER_TAR" \
  --new_tag "$IMAGE_TAG" \
  --output "$RAW_TAR"

# --- 5. Rewrite the image config inside the tarball ---------------------------
# crane append cannot set config fields, so edit the docker-format
# tarball directly: replace the config JSON (recomputing its sha256
# name) and point manifest.json at it. Layers are copied byte-for-byte.
echo "== setting image config (user/entrypoint/env/ports) =="
python3 - "$RAW_TAR" "$OUT_TAR" <<'PY'
import hashlib, io, json, sys, tarfile

src_path, out_path = sys.argv[1], sys.argv[2]
src = tarfile.open(src_path, "r")
names = src.getnames()
if "manifest.json" not in names:
    sys.exit("unexpected tarball layout: manifest.json missing "
             "(crane --output is expected to write docker format)")

manifest = json.loads(src.extractfile("manifest.json").read())
entry = manifest[0]
old_cfg_name = entry["Config"]
config = json.loads(src.extractfile(old_cfg_name).read())

cfg = config.setdefault("config", {})
cfg["User"] = "10001:10001"
cfg["Entrypoint"] = ["/app/pingora-proxy-manager"]
cfg["WorkingDir"] = "/app"
env = [e for e in cfg.get("Env", [])
       if not e.startswith(("PPM_", "RUST_LOG="))]
env += ["PPM_DATA_DIR=/data", "PPM_WEB_DIR=/app/frontend", "RUST_LOG=info", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"]
cfg["Env"] = env
cfg["ExposedPorts"] = {"80/tcp": {}, "81/tcp": {}, "443/tcp": {}}
labels = cfg.get("Labels") or {}
labels["org.opencontainers.image.title"] = "pingora-proxy-manager"
labels["org.opencontainers.image.version"] = "0.1.2"
cfg["Labels"] = labels

new_cfg = json.dumps(config, separators=(",", ":")).encode()
new_cfg_name = hashlib.sha256(new_cfg).hexdigest() + ".json"
entry["Config"] = new_cfg_name
new_manifest = json.dumps(manifest, separators=(",", ":")).encode()

out = tarfile.open(out_path, "w")
for member in src.getmembers():
    if member.name == "manifest.json":
        data, name = new_manifest, member.name
    elif member.name == old_cfg_name:
        data, name = new_cfg, new_cfg_name
    else:
        f = src.extractfile(member)
        data = f.read() if f is not None else None
        name = member.name
    info = tarfile.TarInfo(name)
    info.mode = member.mode
    info.mtime = member.mtime
    info.type = member.type
    if data is None:
        info.size = 0
        out.addfile(info)
    else:
        info.size = len(data)
        out.addfile(info, io.BytesIO(data))
out.close()
src.close()
print(f"config rewritten: {old_cfg_name} -> {new_cfg_name}")
PY

echo
echo "== image assembled =="
ls -lh "$OUT_TAR"
sha256sum "$OUT_TAR"
echo "tag inside tarball: $IMAGE_TAG (base: $BASE_IMAGE)"
