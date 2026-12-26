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
# Scenarios: 1-9 core data plane, 10-11 certificate actions
# (renew/validate/test-http/download), 12 access-log endpoints,
# 13 cleanup. Reconciled against server/src/api.rs on 2026-12-11.
#
# Usage:
#   ADMIN_PASSWORD='...' ./tests/integration.sh
#   BASE=127.0.0.1 ADMIN_PASSWORD='...' PPM_SETUP_TOKEN='...' ./tests/integration.sh
#
# ADMIN_PASSWORD is required from the environment (no default password
# is baked into this script). When the instance was deployed with a
# setup token, pass it as PPM_SETUP_TOKEN for the first-admin setup.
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
ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
if [ -z "$ADMIN_PASSWORD" ]; then
  echo "error: ADMIN_PASSWORD must be set in the environment (no default)" >&2
  exit 1
fi
SETUP_TOKEN="${PPM_SETUP_TOKEN:-}"

# The proxy targets the admin service itself, addressed by its
# container-internal port (the API track serves UI+API on 81 in-container).
UPSTREAM_HOST="${UPSTREAM_HOST:-127.0.0.1}"
UPSTREAM_PORT="${UPSTREAM_PORT:-81}"
UPSTREAM_SCHEME="${UPSTREAM_SCHEME:-http}"

# API paths (defaults = contract in tests/README.md).
HEALTH_PATH="${HEALTH_PATH:-/api/health}"
SETUP_PATH="${SETUP_PATH:-/api/setup}"
LOGIN_PATH="${LOGIN_PATH:-/api/auth/login}"
PROXY_HOSTS_PATH="${PROXY_HOSTS_PATH:-/api/proxy-hosts}"
ACCESS_LISTS_PATH="${ACCESS_LISTS_PATH:-/api/access-lists}"
CERTIFICATES_PATH="${CERTIFICATES_PATH:-/api/certificates}"
LOGS_PATH="${LOGS_PATH:-/api/logs}"

# Self-signed fixture for the custom-certificate scenario (CN/SAN
# cert-custom.local, valid 2026-2036). Throwaway test material only,
# generated for this script; the matching key is not used anywhere else.
FIXTURE_CERT_PEM='-----BEGIN CERTIFICATE-----
MIIDNzCCAh+gAwIBAgIUHxCn5WeaxKHApa00Q8nYocSz+AowDQYJKoZIhvcNAQEL
BQAwHDEaMBgGA1UEAwwRY2VydC1jdXN0b20ubG9jYWwwHhcNMjYxMjExMDYzOTA0
WhcNMzYxMjA4MDYzOTA0WjAcMRowGAYDVQQDDBFjZXJ0LWN1c3RvbS5sb2NhbDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIIke0FMVthGxldtPXsoEwh
ZqXfs+CBU8MdjILL97iAvOWOUnZLhF6E8uv5fCV5HwVsucmgZY4mkce3zoiTGbIh
UHhZPD0G8sERyhot+C0fhmr3ifTqrsYisSbloZYjGpwMKqw/bAJ/NbILGp7ZH+12
+v1GbAiJ3qyNR2MrN3awvfKnYZQthVBMtECaNLqYZ7V/5VcMrNlhqqzDTShMngtV
AMU1pl+5LtW/hfr9Qy+iyT9aBmZtRnvnbeEsPRqUJwiNPu3krRnlTTaaK42NiMHL
sNSBdmtm/PAtYFrMO+S9Mr7GZ16zlA76590iarjCdNwNbsceMsATPfBt/kNVxl8C
AwEAAaNxMG8wHQYDVR0OBBYEFLxnXKIDMeYufzmcxLc1jM/JQxweMB8GA1UdIwQY
MBaAFLxnXKIDMeYufzmcxLc1jM/JQxweMA8GA1UdEwEB/wQFMAMBAf8wHAYDVR0R
BBUwE4IRY2VydC1jdXN0b20ubG9jYWwwDQYJKoZIhvcNAQELBQADggEBAIyd1ipB
pOhJlgHYfkDYkCPj3ipeP6FRdeLGv8ySAJ4W7Oadqc1k5E7hQlGD74CQzoX+LE6f
/5DF40aBddNBouGuIIeYX7apFbxEmoRetK3oNDBf5xrAnuq7q7rAK5OO1/3ieMO+
IrfeWF5NQQdmprzDL2H1SBamadpPSq72xQO5DoM8E7+j1agZg8itWD9YS1FeZL7H
eR53Z9kRyFEZYG/CrYntI/bn2yqeQuSE8LL34tWUM34Y0bTegenm/JJErmHLrHdm
GihTN2nlV66xCQoM3SPxM+mThXl7MJjb+1vGzVDvr2ms5ZrFxjv7Yh/S1ishEiSe
0zxlRDXM8bj8Zjk=
-----END CERTIFICATE-----'
FIXTURE_KEY_PEM='-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDSCJHtBTFbYRsZ
XbT17KBMIWal37PggVPDHYyCy/e4gLzljlJ2S4RehPLr+XwleR8FbLnJoGWOJpHH
t86IkxmyIVB4WTw9BvLBEcoaLfgtH4Zq94n06q7GIrEm5aGWIxqcDCqsP2wCfzWy
Cxqe2R/tdvr9RmwIid6sjUdjKzd2sL3yp2GULYVQTLRAmjS6mGe1f+VXDKzZYaqs
w00oTJ4LVQDFNaZfuS7Vv4X6/UMvosk/WgZmbUZ7523hLD0alCcIjT7t5K0Z5U02
miuNjYjBy7DUgXZrZvzwLWBazDvkvTK+xmdes5QO+ufdImq4wnTcDW7HHjLAEz3w
bf5DVcZfAgMBAAECggEAAN7eNPX/YIxh9cp01Qx8BCKrVwPekNzmRVW+/tZBSVH+
bxrCe3r+eN4engs0+jU+yKGN9i3ds6rI+yr8OebYBqTWGaR9X/8FjIVvtUG6Ojds
nugD+d+ftgvDu9ahhGGkIWgHZ9emLWnQ/4N6Hx+AXxMK29yq8C6dMl4ETRYiVlnJ
8OTiApTnPF+FHlNR6bEQSJD0cwMaFe9FVdIB6lrF/gyNiNwZzh9hV8Br3GzS/KhY
5tbZiWHFegApLNIPK+3dYJoJKmQecSXODH1V94gH0I3xerhuZR5J2wf2oXWA0muP
VjSuvp3EM3Ujc6whc4pNv4TScMiZOQI/zmtcXE6M7QKBgQD1fPpAuIJGco4jJQJe
8ghaEh+oOx2nuxiYeMjOleE29LlYbW6p1t8vLrOdZGvhWZNmZ8EOfq7uHhC5VPcP
gq2fobIMBJUtNEj9itonxr1Xt3rlrhtutPn3ZVLeg+pEljV3bF53aUtOsPRKRFtN
F1Gwy00H8DED44Ci/k+1BGX9KwKBgQDbBvDNCpOyBri8J9sfjMQMMebBVqlmIqdZ
naD/1WYjxB0C/PKhHMHAwiSBarAP5Ul3Hv2RCPxQUOzPQuebjkmrtT333zGP3gYv
Nnvk5TY7Qc4nlRlBRpgiRyID+pVCSL1uKG+F9V+u+aBZtMNuLwAGPTe1FSZS0Zto
aD9GzSkJnQKBgQCIZj6uQ1avSetL/75HfvfBBBzu3pnlnoFWBpacoo6WeHebeIJq
f+dWUf6ezzNZ7OmHltKf+Se9SptEPr9fsN5DuhYxs0In8cs0hTgdrcF6wYnZoFnB
s3DIU1YuKOG75jIi/uWmN60ONigmM8D/HpvXPb65UG4LmRbaea9UBvOcLQKBgDs4
jTNjgLvKBXkaba0CKqABfhsYi4UKKaWZcUa7NHrHM/Dy48ecNucfly9G4YPqwwpq
XrUwcMhmmSERPf5ZYqICx1aWCpiTt6hcWvNw5lDvYgZh0gpMRCZAhXn97w2VDWMT
m9PknJJ6/FhE//Jy0tbdBor3xPzvn82DIljKcCYhAoGBAOUinXiFCbaPifLyo93X
/eToJ9SN4Ru97qgkDM/fGCky34f9OQYgDHX15mCI1DMA6gE1yg3MHyXNM+4+RxBs
ADOzdbcSdrafTXJ38mDQXUBodN08mXF1RDjm6t0LtiDeF84aeyqps2URpQ+5+vmA
TUw2Lpdqz57/VPrdrhg1Op7o
-----END PRIVATE KEY-----'
export FIXTURE_CERT_PEM FIXTURE_KEY_PEM

PASS=0
FAIL=0
STEP=0
TOKEN=""
HOST_A_ID=""
HOST_B_ID=""
ACL_ID=""
CERT_LE_ID=""
CERT_CU_ID=""
EARLY_CERT_ID=""
ORIG_ALLOW_PRIVATE=""
SETTINGS_TOUCHED=0
BODY_FILE="$(mktemp)"
REQ_FILE="$(mktemp)"

# Restore allow_private_upstreams to its pre-suite value no matter how
# the suite ends (the suite turns it on for its loopback upstream;
# leaving it on would weaken the instance's SSRF guard).
restore_settings() {
  if [ "$SETTINGS_TOUCHED" = "1" ] && [ -n "$TOKEN" ]; then
    curl -s -o /dev/null -X PUT "$ADMIN_BASE/api/settings" \
      -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
      -d "{\"allow_private_upstreams\":${ORIG_ALLOW_PRIVATE:-false}}" || true
    SETTINGS_TOUCHED=0
  fi
}
trap 'restore_settings; rm -f "$BODY_FILE" "$REQ_FILE"' EXIT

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
ADMIN_NAME="$ADMIN_NAME" ADMIN_EMAIL="$ADMIN_EMAIL" \
ADMIN_PASSWORD="$ADMIN_PASSWORD" SETUP_TOKEN="$SETUP_TOKEN" \
python3 - "$REQ_FILE" <<'PYEOF'
import json, os, sys
body = {
    "name": os.environ["ADMIN_NAME"],
    "email": os.environ["ADMIN_EMAIL"],
    "password": os.environ["ADMIN_PASSWORD"],
}
if os.environ.get("SETUP_TOKEN"):
    body["setup_token"] = os.environ["SETUP_TOKEN"]
open(sys.argv[1], "w").write(json.dumps(body))
PYEOF
code=$(req POST "$ADMIN_BASE$SETUP_PATH" \
  -H 'Content-Type: application/json' \
  -d @"$REQ_FILE")
check "setup creates first admin (or already done)" "$code" 200 201 400 409

# --- 3. Login ---------------------------------------------------------------
ADMIN_EMAIL="$ADMIN_EMAIL" ADMIN_PASSWORD="$ADMIN_PASSWORD" \
python3 - "$REQ_FILE" <<'PYEOF'
import json, os, sys
body = {"email": os.environ["ADMIN_EMAIL"], "password": os.environ["ADMIN_PASSWORD"]}
open(sys.argv[1], "w").write(json.dumps(body))
PYEOF
code=$(req POST "$ADMIN_BASE$LOGIN_PATH" \
  -H 'Content-Type: application/json' \
  -d @"$REQ_FILE")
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

# The suite's upstream is loopback (the admin service itself). The SSRF
# guard (SECURITY-REVIEW #6) refuses private forward targets by default,
# so the test instance explicitly opts in — production default stays off.
req GET "$ADMIN_BASE/api/settings" "${auth_header[@]}" >/dev/null
ORIG_ALLOW_PRIVATE="$(json_get "$BODY_FILE" allow_private_upstreams)"
case "$ORIG_ALLOW_PRIVATE" in
  True) ORIG_ALLOW_PRIVATE=true ;;
  *) ORIG_ALLOW_PRIVATE=false ;;
esac
code=$(req PUT "$ADMIN_BASE/api/settings" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"allow_private_upstreams":true}')
SETTINGS_TOUCHED=1
check "settings allow private upstreams for the test instance" "$code" 200

# --- 3b. Fixture certificate, created early ----------------------------------
# The HTTPS scenarios below need a certificate attached to their hosts:
# the data plane has no fallback certificate, so an SNI name without one
# fails the TLS handshake (correct product behavior). The self-signed
# fixture is created now and attached to both test hosts; the dedicated
# certificate scenarios further down create their own records.
python3 - "$REQ_FILE" <<'PY'
import json, os, sys
body = {
    "domain_names": ["cert-custom.local"],
    "provider": "custom",
    "cert_pem": os.environ["FIXTURE_CERT_PEM"],
    "key_pem": os.environ["FIXTURE_KEY_PEM"],
    "auto_renew": False,
    "enabled": True,
}
open(sys.argv[1], "w").write(json.dumps(body))
PY
code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d @"$REQ_FILE")
EARLY_CERT_ID="$(json_get "$BODY_FILE" id)"
check "create fixture certificate for HTTPS scenarios" "$code" 200 201

# --- 4. Create proxy host ---------------------------------------------------
# ssl_forced=true: the data plane redirects HTTP->HTTPS only when the host
# has ssl_forced set or a certificate attached (server/src/proxy.rs), and
# scenario 7 depends on that redirect.
code=$(req POST "$ADMIN_BASE$PROXY_HOSTS_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"domain_names\":[\"$TEST_HOST\"],\"forward_scheme\":\"$UPSTREAM_SCHEME\",\"forward_host\":\"$UPSTREAM_HOST\",\"forward_port\":$UPSTREAM_PORT,\"certificate_id\":${EARLY_CERT_ID:-0},\"ssl_forced\":true,\"enabled\":true}")
HOST_A_ID="$(json_get "$BODY_FILE" id)"
check "create proxy host" "$code" 200 201

# The data plane polls the snapshot every 5s; wait until the host is live
# (ssl_forced answers 301 on HTTP once the snapshot carries it).
for _ in $(seq 1 18); do
  probe=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $TEST_HOST" \
    "http://$BASE:$HTTP_PORT/" 2>/dev/null || true)
  [ "$probe" = "301" ] && break
  sleep 1
done

# --- 5. Proxy host serves traffic over HTTPS --------------------------------
# The data plane applies new hosts on its 5s snapshot poll, so the first
# HTTPS attempts inside that window can still fail (000/502). Retry like
# scenario 12 does until the host is fully live, up to ~15s.
code=000
for _ in $(seq 1 15); do
  code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
    --resolve "$TEST_HOST:$HTTPS_PORT:$BASE" -H "Host: $TEST_HOST" \
    "https://$TEST_HOST:$HTTPS_PORT/" 2>/dev/null || true)
  [ -z "$code" ] && code=000
  [ "$code" = "200" ] && break
  sleep 1
done
check "proxy host answers on 443" "$code" 200

# --- 6. Unknown host -> 404 --------------------------------------------------
code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
  --resolve "$UNKNOWN_HOST:$HTTPS_PORT:$BASE" -H "Host: $UNKNOWN_HOST" \
  "https://$UNKNOWN_HOST:$HTTPS_PORT/" 2>/dev/null || true)
[ -z "$code" ] && code=000
check "unknown host is not served (404 or TLS refusal)" "$code" 404 000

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
  -d '{"name":"deny-local","satisfy_any":false,"pass_auth":false,"clients":[{"address":"127.0.0.1","directive":"deny"},{"address":"172.17.0.1","directive":"deny"}],"auth_items":[]}')
ACL_ID="$(json_get "$BODY_FILE" id)"
check "create access list (deny 127.0.0.1)" "$code" 200 201

code=$(req POST "$ADMIN_BASE$PROXY_HOSTS_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"domain_names\":[\"$DENY_HOST\"],\"forward_scheme\":\"$UPSTREAM_SCHEME\",\"forward_host\":\"$UPSTREAM_HOST\",\"forward_port\":$UPSTREAM_PORT,\"certificate_id\":${EARLY_CERT_ID:-0},\"ssl_forced\":false,\"access_list_id\":${ACL_ID:-0},\"enabled\":true}")
HOST_B_ID="$(json_get "$BODY_FILE" id)"
check "create proxy host with access list" "$code" 200 201

code=000
for _ in $(seq 1 18); do
  code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
    --resolve "$DENY_HOST:$HTTPS_PORT:$BASE" -H "Host: $DENY_HOST" \
    "https://$DENY_HOST:$HTTPS_PORT/" 2>/dev/null || true)
  [ -z "$code" ] && code=000
  [ "$code" != "000" ] && break
  sleep 1
done
check "access list denies local client with 403" "$code" 403

# --- 9. Toggle off -> host stops serving --------------------------------------
# The API has no /disable route; POST /{id}/toggle flips `enabled`
# (server/src/api.rs resource()).
if [ -n "$HOST_A_ID" ]; then
  req POST "$ADMIN_BASE$PROXY_HOSTS_PATH/$HOST_A_ID/toggle" "${auth_header[@]}" >/dev/null
fi
# Wait for the snapshot poll to drop the disabled host. Once dropped, the
# SNI name has no certificate, so the handshake itself is refused (000) —
# three consecutive refusals mean the host is gone, not just slow.
code=000
gone=0
for _ in $(seq 1 18); do
  code=$(curl -sk -o "$BODY_FILE" -w '%{http_code}' \
    --resolve "$TEST_HOST:$HTTPS_PORT:$BASE" -H "Host: $TEST_HOST" \
    "https://$TEST_HOST:$HTTPS_PORT/" 2>/dev/null || true)
  [ -z "$code" ] && code=000
  if [ "$code" = "404" ] || [ "$code" = "503" ]; then break; fi
  if [ "$code" = "000" ]; then
    gone=$((gone + 1))
    [ "$gone" -ge 3 ] && break
  else
    gone=0
  fi
  sleep 1
done
check "disabled host stops being served (404, 503 or TLS refusal)" "$code" 404 503 000

# --- 10. Certificate actions: letsencrypt lifecycle ---------------------------
# Contract (server/src/api.rs): renew on letsencrypt queues an ACME
# request (200, status "queued"); on custom it is 409. validate parses
# the on-disk PEM and is 422 while no certificate file exists; download
# is 404 in the same state.
code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"domain_names":["cert-le.local"],"provider":"letsencrypt","auto_renew":true,"enabled":true}')
CERT_LE_ID="$(json_get "$BODY_FILE" id)"
check "create letsencrypt certificate" "$code" 200 201

if [ -n "$CERT_LE_ID" ]; then
  code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_LE_ID/renew" "${auth_header[@]}")
  check "letsencrypt renew returns 200" "$code" 200
  check "letsencrypt renew is queued" "$(json_get "$BODY_FILE" status)" "queued"

  code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_LE_ID/validate" "${auth_header[@]}")
  check "validate without a cert file returns 422" "$code" 422

  code=$(req GET "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_LE_ID/download" "${auth_header[@]}")
  check "download without a cert file returns 404" "$code" 404

  # test-http probes each domain on port 80; the handler answers 200
  # with a per-domain report (reachability itself is not asserted:
  # cert-le.local intentionally does not resolve).
  code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_LE_ID/test-http" "${auth_header[@]}")
  check "test-http returns a report" "$code" 200
fi

# --- 11. Certificate actions: custom upload -----------------------------------
# Upload fields are cert_pem/key_pem (server/src/model.rs). The body is
# built with python3 so the PEM newlines are JSON-escaped correctly.
python3 - "$REQ_FILE" <<'PY'
import json, os, sys
body = {
    "domain_names": ["cert-custom.local"],
    "provider": "custom",
    "cert_pem": os.environ["FIXTURE_CERT_PEM"],
    "key_pem": os.environ["FIXTURE_KEY_PEM"],
    "auto_renew": False,
    "enabled": True,
}
open(sys.argv[1], "w").write(json.dumps(body))
PY
code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH" "${auth_header[@]}" \
  -H 'Content-Type: application/json' \
  -d @"$REQ_FILE")
CERT_CU_ID="$(json_get "$BODY_FILE" id)"
check "create custom certificate with PEM upload" "$code" 200 201

if [ -n "$CERT_CU_ID" ]; then
  code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_CU_ID/validate" "${auth_header[@]}")
  check "validate uploaded certificate returns 200" "$code" 200
  check "validate report parses the chain" "$(json_get "$BODY_FILE" checks.parsed)" "True"

  # validate persists expires_at parsed from the certificate itself.
  code=$(req GET "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_CU_ID" "${auth_header[@]}")
  exp="$(json_get "$BODY_FILE" expires_at)"
  STEP=$((STEP + 1))
  if [ "$code" = "200" ] && [ -n "$exp" ] && [ "$exp" != "None" ]; then
    echo "[$STEP] PASS - expires_at filled from the certificate ($exp)"
    PASS=$((PASS + 1))
  else
    echo "[$STEP] FAIL - expires_at filled from the certificate (got '$exp', http $code)"
    FAIL=$((FAIL + 1))
  fi

  code=$(req POST "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_CU_ID/renew" "${auth_header[@]}")
  check "custom renew is rejected with 409" "$code" 409

  code=$(req GET "$ADMIN_BASE$CERTIFICATES_PATH/$CERT_CU_ID/download" "${auth_header[@]}")
  STEP=$((STEP + 1))
  if [ "$code" = "200" ] && grep -q "BEGIN CERTIFICATE" "$BODY_FILE"; then
    echo "[$STEP] PASS - download returns the certificate PEM"
    PASS=$((PASS + 1))
  else
    echo "[$STEP] FAIL - download returns the certificate PEM (http $code)"
    FAIL=$((FAIL + 1))
  fi
fi

# --- 12. Access-log endpoints ---------------------------------------------------
# Contract: GET /api/logs?source=global|<proxy-host-id>&limit=n and
# GET /api/proxy-hosts/{id}/logs both return {"lines": [...]} read from
# /data/logs/access.log (missing file = empty list). Bad source = 400,
# unknown host id = 404. Line content is not asserted (log writes race
# the snapshot poll); status codes are the contract.
code=$(req GET "$ADMIN_BASE$LOGS_PATH" "${auth_header[@]}")
check "global access log returns 200" "$code" 200

if [ -n "$HOST_A_ID" ]; then
  code=$(req GET "$ADMIN_BASE$LOGS_PATH?source=$HOST_A_ID" "${auth_header[@]}")
  check "access log by host source returns 200" "$code" 200

  code=$(req GET "$ADMIN_BASE$PROXY_HOSTS_PATH/$HOST_A_ID/logs" "${auth_header[@]}")
  check "per-host access log returns 200" "$code" 200
fi

code=$(req GET "$ADMIN_BASE$PROXY_HOSTS_PATH/999999/logs" "${auth_header[@]}")
check "per-host log for unknown host returns 404" "$code" 404

code=$(req GET "$ADMIN_BASE$LOGS_PATH?source=not-a-number" "${auth_header[@]}")
check "log with invalid source returns 400" "$code" 400

# --- 13. Cleanup ---------------------------------------------------------------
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
for id in "$CERT_LE_ID" "$CERT_CU_ID" "$EARLY_CERT_ID"; do
  if [ -n "$id" ]; then
    c=$(req DELETE "$ADMIN_BASE$CERTIFICATES_PATH/$id" "${auth_header[@]}")
    case "$c" in 200|204|404) ;; *) cleanup_ok=0 ;; esac
  fi
done
restore_settings
STEP=$((STEP + 1))
if [ "$cleanup_ok" = "1" ]; then
  echo "[$STEP] PASS - cleanup deletes created hosts, access list and certificates"
  PASS=$((PASS + 1))
else
  echo "[$STEP] FAIL - cleanup deletes created hosts, access list and certificates"
  FAIL=$((FAIL + 1))
fi

echo
echo "RESULT: $PASS passed, $FAIL failed, $STEP total"
[ "$FAIL" -eq 0 ]
