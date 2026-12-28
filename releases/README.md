# Prebuilt Docker images — v0.2.4

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.2.4) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.2.4.tar.part1 pingora-proxy-manager-0.2.4.tar.part2 > pingora-proxy-manager-0.2.4.tar
echo "3689910fdd8cac431d13680a1ebe961ab1f607b144b808dff5cdb7b02cd27ac5  pingora-proxy-manager-0.2.4.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.2.4-arm64.tar.part1 pingora-proxy-manager-0.2.4-arm64.tar.part2 > pingora-proxy-manager-0.2.4-arm64.tar
echo "8a2aa55674fe3a272eebec61d29388937e61bd14f6cd47b8d7d13869c1a4bca1  pingora-proxy-manager-0.2.4-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.2.4.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.2.4
```

SHA-256:
- amd64 tarball: `3689910fdd8cac431d13680a1ebe961ab1f607b144b808dff5cdb7b02cd27ac5`
- arm64 tarball: `8a2aa55674fe3a272eebec61d29388937e61bd14f6cd47b8d7d13869c1a4bca1`
