# Prebuilt Docker images — v0.1.0

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). Easiest path: the one-command installer downloads and
verifies these for you:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts (GitHub API file-size limit).
Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.0.tar.part1 pingora-proxy-manager-0.1.0.tar.part2 > pingora-proxy-manager-0.1.0.tar
echo "1f0770b9ca9e406188672792e1fc4fc41183847291fb28bb00304415f9e2512d  pingora-proxy-manager-0.1.0.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.0-arm64.tar.part1 pingora-proxy-manager-0.1.0-arm64.tar.part2 > pingora-proxy-manager-0.1.0-arm64.tar
echo "614a75886dc9f77ad986acb71aac9f332f5e4d9d07b50199cea8053cfdcfb1e7  pingora-proxy-manager-0.1.0-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.0.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.0
```

SHA-256:
- amd64 tarball: `1f0770b9ca9e406188672792e1fc4fc41183847291fb28bb00304415f9e2512d`
- arm64 tarball: `614a75886dc9f77ad986acb71aac9f332f5e4d9d07b50199cea8053cfdcfb1e7`
