# Prebuilt Docker images — v0.2.0

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.2.0) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.2.0.tar.part1 pingora-proxy-manager-0.2.0.tar.part2 > pingora-proxy-manager-0.2.0.tar
echo "cd79b5b29f3b363911fd9ed3351dd6e9c10b32ea62d6395e7ed9a7f839da96a3  pingora-proxy-manager-0.2.0.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.2.0-arm64.tar.part1 pingora-proxy-manager-0.2.0-arm64.tar.part2 > pingora-proxy-manager-0.2.0-arm64.tar
echo "616798807a10bdde59711395e0b06bf2a3ecd3c46feba3ba8de851c93b093123  pingora-proxy-manager-0.2.0-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.2.0.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.2.0
```

SHA-256:
- amd64 tarball: `cd79b5b29f3b363911fd9ed3351dd6e9c10b32ea62d6395e7ed9a7f839da96a3`
- arm64 tarball: `616798807a10bdde59711395e0b06bf2a3ecd3c46feba3ba8de851c93b093123`
