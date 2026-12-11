#!/usr/bin/env bash
# build-image.sh — static Go build + crane assemble of ppm-test-site:0.1.0
# on scratch (binary only; index.html is embedded via go:embed).
# Output: test-site/ppm-test-site.tar + sha256.
# Usage:
#   ./build-image.sh           full build + image assemble
#   ./build-image.sh --check   validate prerequisites only
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO="${GO:-$HOME/workspace/tools/go/bin/go}"
CRANE="${CRANE:-$HOME/workspace/tools/crane}"
IMAGE="ppm-test-site:0.1.0"
OUT="$DIR/ppm-test-site.tar"
BIN="$DIR/ppm-test-site"

check() {
  local fail=0
  for t in "$GO" "$CRANE"; do
    if [ -x "$t" ]; then echo "OK  $t"; else echo "MISSING  $t"; fail=1; fi
  done
  for f in main.go go.mod index.html; do
    if [ -f "$DIR/$f" ]; then echo "OK  $f"; else echo "MISSING  $f"; fail=1; fi
  done
  if [ "$fail" -ne 0 ]; then echo "CHECK FAILED"; exit 1; fi
  echo "CHECK PASSED"
}

if [ "${1:-}" = "--check" ]; then
  check
  exit 0
fi

check

echo "== go build (static, CGO_ENABLED=0) =="
(cd "$DIR" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$GO" build -trimpath -ldflags='-s -w' -o "$BIN" .)
ls -la "$BIN"

echo "== crane append on empty base + config patch -> $IMAGE =="
LAYER="$DIR/.layer.tar"
RAW="$DIR/.raw-image.tar"
tar -cf "$LAYER" -C "$DIR" "$(basename "$BIN")"
# crane 0.20.x: scratch must be the OCI empty base; append cannot set
# entrypoint/user/ports and mutate cannot read a local tarball, so the
# image config JSON inside the docker tarball is patched with python3.
"$CRANE" append \
  --oci-empty-base \
  --new_layer "$LAYER" \
  --new_tag "$IMAGE" \
  --output "$RAW"
python3 - "$RAW" "$OUT" <<'PY'
import hashlib, io, json, sys, tarfile

src, dst = sys.argv[1], sys.argv[2]
with tarfile.open(src) as tf:
    members = {m.name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}
manifest = json.loads(members["manifest.json"])
cfg_name = manifest[0]["Config"]
cfg = json.loads(members[cfg_name])
cfg["architecture"] = "amd64"
cfg["os"] = "linux"
cfg.setdefault("config", {}).update({
    "Entrypoint": ["/ppm-test-site"],
    "User": "10001:10001",
    "ExposedPorts": {"8080/tcp": {}},
    "WorkingDir": "/",
})
cfg_bytes = json.dumps(cfg).encode()
new_cfg_name = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
del members[cfg_name]
members[new_cfg_name] = cfg_bytes
manifest[0]["Config"] = new_cfg_name
members["manifest.json"] = json.dumps(manifest).encode()
with tarfile.open(dst, "w") as tf:
    for name, data in members.items():
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
print("config patched:", new_cfg_name)
PY
rm -f "$LAYER" "$RAW"

sha256sum "$OUT"
ls -la "$OUT"
echo "DONE: $IMAGE -> $OUT"
