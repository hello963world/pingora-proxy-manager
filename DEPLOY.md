# Deploy Runbook — AWS Test Server

Deployment of Pingora Proxy Manager on the dedicated AWS test server.
The server is weak and AWS-sensitive; this runbook is the only supported
way to put a build on it.

| Item | Value |
|---|---|
| Server | `13.62.45.102` (x86_64, Ubuntu 24.04, Docker) |
| SSH user | `ubuntu` |
| SSH key | `~/.ssh/se-aws-test.pem` (path reference only — never copy, print, or commit the key itself) |
| Test ports on the server | `18080` → 80, `18443` → 443, `127.0.0.1:18081` → 81 (admin, localhost only) |
| Runtime directories on the server | `~/ppm/data`, `~/ppm/letsencrypt` |

## Server rules (hard)

- **Never build or compile on the server.** Images are built locally,
  transferred as a tarball, and only `docker load`ed there.
- **Touch nothing outside Docker.** No IAM, instance, security-group,
  disk, or any other AWS/host settings changes. SSH key auth only.
- Run **one container at a time**, sequentially, with resource caps and
  log caps (below). The server has ~2 vCPU / 2 GB RAM.
- Keep only the **current and previous** images on the server; delete the
  transferred tarball right after `docker load`.
- The admin port stays bound to `127.0.0.1` on the server. Reach it via
  SSH tunnel, never publicly.

## 1. Build the image locally

```bash
cd web && npm ci && npm run build && cd ..        # produces web/dist
docker build -t pingora-proxy-manager:0.1.0 .
```

The image contains only the Rust binary and the prebuilt `web/dist` —
there is no Node.js stage in the `Dockerfile`.

## 2. Export, transfer, verify

```bash
docker save pingora-proxy-manager:0.1.0 -o ppm-0.1.0.tar
sha256sum ppm-0.1.0.tar > ppm-0.1.0.tar.sha256
scp -i ~/.ssh/se-aws-test.pem ppm-0.1.0.tar ppm-0.1.0.tar.sha256 \
    ubuntu@13.62.45.102:~/
```

On the server, verify the checksum **before** loading — a mismatch means
the transfer is corrupt; re-transfer, do not load:

```bash
ssh -i ~/.ssh/se-aws-test.pem ubuntu@13.62.45.102
sha256sum -c ppm-0.1.0.tar.sha256
docker load -i ppm-0.1.0.tar
rm ppm-0.1.0.tar ppm-0.1.0.tar.sha256
```

## 3. First run

Prepare the state directories once (the container runs as uid 10001):

```bash
mkdir -p ~/ppm/data ~/ppm/letsencrypt
sudo chown 10001:10001 ~/ppm/data ~/ppm/letsencrypt
```

Run with resource and log caps, on the test ports:

```bash
docker run -d \
  --name pingora-proxy-manager \
  --restart unless-stopped \
  --memory 512m --cpus 1 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  -p 18080:80 \
  -p 18443:443 \
  -p 127.0.0.1:18081:81 \
  -v ~/ppm/data:/data \
  -v ~/ppm/letsencrypt:/etc/letsencrypt \
  pingora-proxy-manager:0.1.0
```

Verify:

```bash
docker ps
curl -fsS http://127.0.0.1:18081/api/health
```

Admin panel from your machine, through an SSH tunnel:

```bash
ssh -i ~/.ssh/se-aws-test.pem -L 18081:127.0.0.1:18081 ubuntu@13.62.45.102
# then open http://127.0.0.1:18081
```

## 4. Integration tests

Run the 10 end-to-end scenarios on the server itself (the admin port is
localhost-bound there):

```bash
scp -i ~/.ssh/se-aws-test.pem -r tests ubuntu@13.62.45.102:~/
ssh -i ~/.ssh/se-aws-test.pem ubuntu@13.62.45.102
BASE=127.0.0.1 ./tests/integration.sh
```

All 10 scenarios must pass before the deployment is considered good.
See `tests/README.md` for the scenario list and configuration.

## 5. Update

1. Build the new image locally under a **new tag** (never reuse a tag):
   `docker build -t pingora-proxy-manager:0.1.1 .`
2. Export, transfer, checksum-verify and `docker load` exactly as in
   steps 1–2.
3. Swap the container (state survives in `~/ppm/data`):

```bash
docker stop pingora-proxy-manager
docker rm pingora-proxy-manager
docker run -d \
  --name pingora-proxy-manager \
  --restart unless-stopped \
  --memory 512m --cpus 1 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  -p 18080:80 -p 18443:443 -p 127.0.0.1:18081:81 \
  -v ~/ppm/data:/data \
  -v ~/ppm/letsencrypt:/etc/letsencrypt \
  pingora-proxy-manager:0.1.1
curl -fsS http://127.0.0.1:18081/api/health
```

4. Re-run the integration tests (step 4).
5. Housekeeping: once the new version is verified, delete the image
   older than the previous one so only current + previous remain:

```bash
docker images pingora-proxy-manager
docker rmi pingora-proxy-manager:<oldest-tag>
```

## 6. Rollback

The previous image is still on the server. Rollback is the same swap as
an update, using the previous tag:

```bash
docker stop pingora-proxy-manager
docker rm pingora-proxy-manager
docker run -d \
  --name pingora-proxy-manager \
  --restart unless-stopped \
  --memory 512m --cpus 1 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  -p 18080:80 -p 18443:443 -p 127.0.0.1:18081:81 \
  -v ~/ppm/data:/data \
  -v ~/ppm/letsencrypt:/etc/letsencrypt \
  pingora-proxy-manager:0.1.0   # <-- previous known-good tag
curl -fsS http://127.0.0.1:18081/api/health
```

No data migration is needed for a rollback: the database and certificates
live in `~/ppm/data`, outside the image.

## 7. Teardown

```bash
docker stop pingora-proxy-manager
docker rm pingora-proxy-manager
```

State in `~/ppm/data` and `~/ppm/letsencrypt` is kept unless explicitly
removed; removing it destroys the instance's database and certificates.

## 8. The web2 preview (Cloudflare-style frontend)

The alternative frontend in `web2/` (Astro + React, see the README's
Frontends section) is **not** part of the main image. On the test server
it runs as its own static container, published through the manager
itself:

| Item | Value |
|---|---|
| Preview URL | `https://cf.13.62.45.102.sslip.io` |
| Main panel (unchanged) | `https://13.62.45.102.sslip.io` |
| Container | `ppm-web2` (image `ppm-web2:0.1.0`), host port `18091` → container `8080` |
| Routing | Proxy host `cf.13.62.45.102.sslip.io` → `172.17.0.1:18091`, with a `/api` location → `172.17.0.1:81` (the panel API), Force SSL on, certificate issued by the panel's own ACME |

The preview image is a minimal static file server (a small Go binary)
with `web2/dist` baked in, assembled locally with `crane` — the same
local-build / tarball / `docker load` flow as the main image, and the
same server rules (never build on the server).

Rebuild and redeploy after a `web2/` change:

```bash
# 1. Build the frontend locally
cd web2 && npm install && npm run build && cd ..   # -> web2/dist

# 2. Reassemble the static image locally (Go static server + new dist),
#    transfer and load it like the main image (steps 1-2), then swap:
docker stop ppm-web2
docker rm ppm-web2
docker run -d \
  --name ppm-web2 \
  --restart unless-stopped \
  --memory 128m --cpus 0.5 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  -p 18091:8080 \
  ppm-web2:0.1.0

# 3. Verify (the proxy host and its certificate persist in panel state;
#    only the container is swapped)
curl -fsS https://cf.13.62.45.102.sslip.io/ -o /dev/null -w "%{http_code}\n"
curl -fsS https://cf.13.62.45.102.sslip.io/api/setup
```
