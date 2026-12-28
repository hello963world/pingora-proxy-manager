# Prebuilt Docker images — v0.2.2

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.2.2) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.2.2.tar.part1 pingora-proxy-manager-0.2.2.tar.part2 > pingora-proxy-manager-0.2.2.tar
echo "b27ae0d47348dcdb8425348af0686c88b22d16bfa8b559ee1480391cc404d5df  pingora-proxy-manager-0.2.2.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.2.2-arm64.tar.part1 pingora-proxy-manager-0.2.2-arm64.tar.part2 > pingora-proxy-manager-0.2.2-arm64.tar
echo "91be0a3505475d0e5f6735883d01bc8f288e3580eca98aadf0d9141b6db71b73  pingora-proxy-manager-0.2.2-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.2.2.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.2.2
```

SHA-256:
- amd64 tarball: `b27ae0d47348dcdb8425348af0686c88b22d16bfa8b559ee1480391cc404d5df`
- arm64 tarball: `91be0a3505475d0e5f6735883d01bc8f288e3580eca98aadf0d9141b6db71b73`
