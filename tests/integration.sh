#!/usr/bin/env bash
# Pingora Proxy Manager — integration scenarios (KICKOFF section 7).
#
# Runs against a test instance published on the test ports:
#   HTTP 18080 -> 80, HTTPS 18443 -> 443, admin 18081 -> 81
# (see TEST-SERVER.md: the test server only runs pre-built images).
#
# API contract assumptions are registered in tests/README.md. Every path
# and value below can be overridden by env, so when the API track finalises
# its routes only the defaults in this header need to change.
#
# Usage:
#   ./tests/integration.sh
#   BASE=13.62.45.102 ADMIN_PASSWORD='...' ./tests/integration.sh
#
# Exit code: 0 when every scenario passes, 1 otherwise.

set -u

BASE="${BASE:-127.0.0.1}"
HTTP_PORT="${HTTP_PORT:-18080}"
HTTPS_PORT="${HTTPS_PORT:-18443}"
ADMIN_PORT="${ADMIN_PORT:-18081}"
ADMIN_BASE="${ADMIN_BASE:-http://${BASE}:${ADMIN_PORT}}"

TEST_HOST="${TEST_HOST:-ppm-test.local}"
DENY_HOST="${DENY_HOST:-ppm-deny.local}"
UNKNOWN_HOST="${UNKNOWN_HOST:-unknown.invalid}"

ADMIN_NAME="${ADMIN_NAME:-Test Admin}"
ADMIN_EMAIL="${ADMIN_EMAIL:-admin@ppm-test.local}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-ppm-test-password-123}"

# The proxy targets the admin service itself, addressed by its
# container-internal port (the API track serves UI+API on 81 in-container).
UPSTREAM_HOST="${UPSTREAM_HOST:-127.0.0.1}"
UPSTREAM_PORT="${UPSTREAM_PORT:-81}"
UPSTREAM_SCHEME="${UPSTREAM_SCHEME:-http}"

# API paths (defaults = contract in tests/README.md).
HEALTH_PATH="${HEALTH_PATH:-/api/health}"
SETUP_PATH="${SETUP_PATH:-/api/setup}"
LOGIN_PATH="${LOGIN_PATH:-/api/tokens}"
PROXY_HOSTS_PATH="${PROXY_HOSTS_PATH:-/api/proxy-hosts}"
ACCESS_LISTS_PATH="${ACCESS_LISTS_PATH:-/api/access-lists}"

PASS=0
FAIL=0
STEP=0
TOKEN=""
HOST_A_ID=""
HOST_B_ID=""
ACL_ID=""
BODY_FILE="$(mktemp)"
trap 'rm -f "$BODY_FILE"' EXIT

# req METHOD URL [curl args...] -> prints HTTP status, body in $BODY_FILE
req() {
  local method="$1" url="$2"; shift 2
  curl -s -o "$BODY_FILE" -w '%{http_code}' -X "$method" "$url" "$@"
}

json_get() {
  # json_get <file> <dotted.key>
  python3 - "$1" "$2" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
    for part in sys.argv[2].split('.'):
        data = data[part]
    print(data)
except Exception:
    pass
PY
}

check() {
  # check <description> <actual> <expected...>
  local desc="$1" actual="$2"; shift 2
  STEP=$((STEP + 1))
  local e
  for e in "$@"; do
    if [ "$actual" = "$e" ]; then
      echo "[$STEP] PASS - $desc (got $actual)"
      PASS=$((PASS + 1))
      return 0
    fi
  done
  echo "[$STEP] FAIL - $desc (expected $*, got $actual)"
  sed 's/^/    body: /' "$BODY_FILE" | head -5
  FAIL=$((FAIL + 1))
  return 1
}

auth_header=()
set_auth() { auth_header=(-H "Authorization: Bearer $TOKEN"); }

echo "== Pingora Proxy Manager integration =="
echo "admin=$ADMIN_BASE http=$BASE:$HTTP_PORT https=$BASE:$HTTPS_PORT"
echo "test_host=$TEST_HOST deny_host=$DENY_HOST upstream=$UPSTREAM_SCHEME://$UPSTREAM_HOST:$UPSTREAM_PORT"
echo

# --- 1. Health -------------------------------------------------------------
code=$(req GET "$ADMIN_BASE$HEALTH_PATH")
check "health endpoint returns 200" "$code" 200

# --- 2. Setup (first admin) -------------------------------------------------
# 409/400 means the instance was already set up; login below is the real gate.
code=$(req POST "$ADMIN_BASE$SETUP_PATH" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"$ADMIN_NAME\",\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\"}")
check "setup creates first admin (or already done)" "$code" 200 201 400 409

# --- 3. Login ---------------------------------------------------------------
code=$(req POST "$ADMIN_BASE$LOGIN_PATH" \
  -H 'Content-Type: application/json' \
  -d "{\"identity\":\"$ADMIN_EMAIL\",\"secret\":\"$ADMIN_PASSWORD\"}")
TOKEN="$(json_get "$BODY_FILE" token)"
STEP=$((STEP + 1))
if [ "$code" = "200" ] && [ -n "$TOKEN" ]; then
  echo "[$STEP] PASS - login returns a token"
  PASS=$((PASS + 1))
else
  echo "[$STEP] FAIL - login returns a token (http $code)"
  sed 's/^/    body: /' "$BODY_FILE" | head -5
  FAIL=$((FAIL + 1))
  echo
  echo "RESULT: $PASS passed, $FAIL failed (aborted: no token)"
  exit 1
fi
set_auth

# --- 4. Create proxy host ---------------------------------------------------
code=$(req POST "$ADMIN_BASE$PROXY_HOSTS_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"domain_names\":[\"$TEST_HOST\"],\"forward_scheme\":\"$UPSTREAM_SCHEME\",\"forward_host\":\"$UPSTREAM_HOST\",\"forward_port\":$UPSTREAM_PORT,\"certificate_id\":0,\"ssl_forced\":false,\"enabled\":true}")
HOST_A_ID="$(json_get "$BODY_FILE" id)"
check "create proxy host" "$code" 200 201

# --- 5. Proxy host serves traffic over HTTPS --------------------------------
code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
  --resolve "$TEST_HOST:$HTTPS_PORT:$BASE" \
  "https://$TEST_HOST:$HTTPS_PORT/")
check "proxy host answers on 443" "$code" 200

# --- 6. Unknown host -> 404 --------------------------------------------------
code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
  --resolve "$UNKNOWN_HOST:$HTTPS_PORT:$BASE" \
  "https://$UNKNOWN_HOST:$HTTPS_PORT/")
check "unknown host returns 404" "$code" 404

# --- 7. HTTP -> HTTPS redirect ----------------------------------------------
headers="$(curl -s -o /dev/null -D - -H "Host: $TEST_HOST" \
  "http://$BASE:$HTTP_PORT/")"
redir_code="$(printf '%s' "$headers" | awk 'NR==1 {print $2}')"
location="$(printf '%s' "$headers" | tr -d '\r' | awk 'tolower($1)=="location:" {print $2}')"
STEP=$((STEP + 1))
case "$redir_code" in
  301|302|307|308)
    case "$location" in
      https://"$TEST_HOST"*)
        echo "[$STEP] PASS - http redirects to https (got $redir_code -> $location)"
        PASS=$((PASS + 1)) ;;
      *)
        echo "[$STEP] FAIL - http redirects to https (location was '$location')"
        FAIL=$((FAIL + 1)) ;;
    esac ;;
  *)
    echo "[$STEP] FAIL - http redirects to https (status was $redir_code)"
    FAIL=$((FAIL + 1)) ;;
esac

# --- 8. Access list deny -> 403 ----------------------------------------------
code=$(req POST "$ADMIN_BASE$ACCESS_LISTS_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"deny-local","satisfy_any":false,"pass_auth":false,"clients":[{"address":"127.0.0.1","directive":"deny"}],"items":[]}')
ACL_ID="$(json_get "$BODY_FILE" id)"
check "create access list (deny 127.0.0.1)" "$code" 200 201

code=$(req POST "$ADMIN_BASE$PROXY_HOSTS_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"domain_names\":[\"$DENY_HOST\"],\"forward_scheme\":\"$UPSTREAM_SCHEME\",\"forward_host\":\"$UPSTREAM_HOST\",\"forward_port\":$UPSTREAM_PORT,\"certificate_id\":0,\"ssl_forced\":false,\"access_list_id\":${ACL_ID:-0},\"enabled\":true}")
HOST_B_ID="$(json_get "$BODY_FILE" id)"
check "create proxy host with access list" "$code" 200 201

code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
  --resolve "$DENY_HOST:$HTTPS_PORT:$BASE" \
  "https://$DENY_HOST:$HTTPS_PORT/")
check "access list denies local client with 403" "$code" 403

# --- 9. Toggle off -> host stops serving --------------------------------------
if [ -n "$HOST_A_ID" ]; then
  req POST "$ADMIN_BASE$PROXY_HOSTS_PATH/$HOST_A_ID/disable" "${auth_header[@]}" >/dev/null
fi
code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
  --resolve "$TEST_HOST:$HTTPS_PORT:$BASE" \
  "https://$TEST_HOST:$HTTPS_PORT/")
check "disabled host returns 404 or 503" "$code" 404 503

# --- 10. Cleanup ---------------------------------------------------------------
cleanup_ok=1
for id in "$HOST_A_ID" "$HOST_B_ID"; do
  if [ -n "$id" ]; then
    c=$(req DELETE "$ADMIN_BASE$PROXY_HOSTS_PATH/$id" "${auth_header[@]}")
    case "$c" in 200|204|404) ;; *) cleanup_ok=0 ;; esac
  fi
done
if [ -n "$ACL_ID" ]; then
  c=$(req DELETE "$ADMIN_BASE$ACCESS_LISTS_PATH/$ACL_ID" "${auth_header[@]}")
  case "$c" in 200|204|404) ;; *) cleanup_ok=0 ;; esac
fi
STEP=$((STEP + 1))
if [ "$cleanup_ok" = "1" ]; then
  echo "[$STEP] PASS - cleanup deletes created hosts and access list"
  PASS=$((PASS + 1))
else
  echo "[$STEP] FAIL - cleanup deletes created hosts and access list"
  FAIL=$((FAIL + 1))
fi

echo
echo "RESULT: $PASS passed, $FAIL failed, $STEP total"
[ "$FAIL" -eq 0 ]
