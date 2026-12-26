# Prebuilt Docker images — v0.1.2

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.2) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.2.tar.part1 pingora-proxy-manager-0.1.2.tar.part2 > pingora-proxy-manager-0.1.2.tar
echo "bf85e9cc369322c2d0b711d4b61c2dfe5888c6fde5aa7a75d6e476b18f7d2063  pingora-proxy-manager-0.1.2.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.2-arm64.tar.part1 pingora-proxy-manager-0.1.2-arm64.tar.part2 > pingora-proxy-manager-0.1.2-arm64.tar
echo "c16c3dbd72d5bc6d1cc8ca3a825eab5d554c49f3c1631a26cbf0c04d59e45f5d  pingora-proxy-manager-0.1.2-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.2.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.2
```

SHA-256:
- amd64 tarball: `bf85e9cc369322c2d0b711d4b61c2dfe5888c6fde5aa7a75d6e476b18f7d2063`
- arm64 tarball: `c16c3dbd72d5bc6d1cc8ca3a825eab5d554c49f3c1631a26cbf0c04d59e45f5d`
