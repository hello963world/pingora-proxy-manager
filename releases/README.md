# Prebuilt Docker images — v0.1.7

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.7) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.7.tar.part1 pingora-proxy-manager-0.1.7.tar.part2 > pingora-proxy-manager-0.1.7.tar
echo "b6fc4ed1e8543e3d58d17c21d4cdd041bc32eff9ada879583e9e71457a280bfe  pingora-proxy-manager-0.1.7.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.7-arm64.tar.part1 pingora-proxy-manager-0.1.7-arm64.tar.part2 > pingora-proxy-manager-0.1.7-arm64.tar
echo "e2372ed6b8f4d75b2ebb5363c55e281683ce6619186e0cfc723c8f19dc218a40  pingora-proxy-manager-0.1.7-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.7.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.7
```

SHA-256:
- amd64 tarball: `b6fc4ed1e8543e3d58d17c21d4cdd041bc32eff9ada879583e9e71457a280bfe`
- arm64 tarball: `e2372ed6b8f4d75b2ebb5363c55e281683ce6619186e0cfc723c8f19dc218a40`
