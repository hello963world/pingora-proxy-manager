#!/usr/bin/env bash
# Pingora Proxy Manager — deploy the locally built image to the AWS test
# server and run it as a disposable test container.
#
# Server rules (owner, see TEST-SERVER.md): NEVER build on the server —
# it only receives the finished tarball, `docker load`s it and runs it.
# Nothing outside Docker is touched. The container runs with CPU/memory
# caps and capped logs, on the test ports:
#
#   18080 -> 80 (HTTP)   18443 -> 443 (HTTPS)   18081 -> 81 (admin/API)
#
# Usage:
#   deploy/deploy-test.sh              transfer, load, run, wait healthy
#   deploy/deploy-test.sh --teardown   remove container, data volume and
#                                      the transferred tarball from the
#                                      server (images are kept: only the
#                                      current + previous tags survive,
#                                      per the standing server rule)
#
# After a successful deploy, run the scenarios from this host:
#   BASE=13.62.45.102 ./tests/integration.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAR="$SCRIPT_DIR/ppm-image.tar"
IMAGE="pingora-proxy-manager:0.2.1"
IMAGE_PREV="pingora-proxy-manager:previous"
CONTAINER="ppm-test"
VOLUME="ppm-test-data"
REMOTE_TAR="ppm-image.tar"   # in the ubuntu user's home on the server

SERVER="${PPM_TEST_SERVER:-ubuntu@13.62.45.102}"
SSH_KEY="${PPM_TEST_KEY:-$HOME/.ssh/se-aws-test.pem}"
SSH=(ssh -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new)
SCP=(scp -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new)

remote() { "${SSH[@]}" "$SERVER" "$@"; }

teardown() {
  echo "== teardown on $SERVER =="
  remote "docker rm -f $CONTAINER >/dev/null 2>&1 || true; \
          docker volume rm $VOLUME >/dev/null 2>&1 || true; \
          rm -f ~/$REMOTE_TAR; \
          echo 'container, volume and tarball removed (images kept)'"
  echo "teardown done"
}

if [ "${1:-}" = "--teardown" ]; then
  teardown
  exit 0
fi

[ -f "$TAR" ] || { echo "image tarball missing: $TAR" >&2; \
                   echo "build it first: deploy/build-image.sh" >&2; exit 1; }
[ -f "$SSH_KEY" ] || { echo "ssh key missing: $SSH_KEY" >&2; exit 1; }

LOCAL_SHA="$(sha256sum "$TAR" | awk '{print $1}')"
echo "== local tarball: $TAR =="
echo "sha256: $LOCAL_SHA"

# Keep the currently deployed image as `previous` before replacing it,
# so the server always holds exactly current + previous.
echo "== retagging existing image as previous (if any) =="
remote "if docker image inspect $IMAGE >/dev/null 2>&1; then \
          docker tag $IMAGE $IMAGE_PREV && echo 'previous updated'; \
        else echo 'no existing image'; fi"

echo "== transferring tarball =="
"${SCP[@]}" "$TAR" "$SERVER:~/$REMOTE_TAR"

echo "== verifying sha256 on server =="
REMOTE_SHA="$(remote "sha256sum ~/$REMOTE_TAR" | awk '{print $1}')"
if [ "$REMOTE_SHA" != "$LOCAL_SHA" ]; then
  echo "SHA256 MISMATCH: local=$LOCAL_SHA remote=$REMOTE_SHA" >&2
  exit 1
fi
echo "sha256 verified: $REMOTE_SHA"

echo "== docker load =="
remote "docker load -i ~/$REMOTE_TAR && rm -f ~/$REMOTE_TAR"
# Tarball is deleted right after load (standing server rule).

PPM_SETUP_TOKEN="${PPM_SETUP_TOKEN:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
echo "setup token (pass to integration.sh as PPM_SETUP_TOKEN): $PPM_SETUP_TOKEN"
echo "== (re)starting test container =="
remote "docker rm -f $CONTAINER >/dev/null 2>&1 || true; \
        docker volume rm $VOLUME >/dev/null 2>&1 || true; \
        docker volume create $VOLUME >/dev/null; \
        docker run -d --name $CONTAINER --restart=no \
          --memory=512m --memory-swap=512m --cpus=1.0 \
          --log-opt max-size=10m --log-opt max-file=3 \
          --cap-add=NET_BIND_SERVICE \
          -p 18080:80 -p 18443:443 -p 127.0.0.1:18081:81 \
          -e PPM_SETUP_TOKEN=$PPM_SETUP_TOKEN \
          --mount type=volume,src=$VOLUME,dst=/data \
          $IMAGE"

echo "== waiting for GET /api/health on 18081 =="
healthy=0
for i in $(seq 1 30); do
  if remote "curl -fsS http://127.0.0.1:18081/api/health" 2>/dev/null; then
    healthy=1
    echo
    echo "healthy after $((i * 2))s"
    break
  fi
  sleep 2
done
if [ "$healthy" -ne 1 ]; then
  echo "container did not become healthy in 60s; last log lines:" >&2
  remote "docker logs --tail 50 $CONTAINER" >&2 || true
  exit 1
fi

# Image hygiene: drop any other tags of this project, keep current +
# previous only.
echo "== pruning old project images (keeping current + previous) =="
remote "docker images pingora-proxy-manager --format '{{.Repository}}:{{.Tag}}' \
        | grep -v -e ':0.2.1\$' -e ':previous\$' \
        | xargs -r docker rmi >/dev/null 2>&1 || true; \
        docker images pingora-proxy-manager"

echo
echo "== deploy done =="
echo "admin/API : 127.0.0.1:18081 on server only (use SSH tunnel: ssh -L 18081:127.0.0.1:18081 $SERVER)"
echo "run tests : BASE=13.62.45.102 PPM_SETUP_TOKEN=<token above> ADMIN_PASSWORD=<secret> ./tests/integration.sh"
echo "teardown  : deploy/deploy-test.sh --teardown"
