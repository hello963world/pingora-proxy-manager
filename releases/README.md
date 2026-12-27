# Prebuilt Docker images — v0.1.3

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.3) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.3.tar.part1 pingora-proxy-manager-0.1.3.tar.part2 > pingora-proxy-manager-0.1.3.tar
echo "68850f12065eb9c118437ed1ff4cbcb637ecd46e7e7dfb222ce4250c74dd7e4a  pingora-proxy-manager-0.1.3.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.3-arm64.tar.part1 pingora-proxy-manager-0.1.3-arm64.tar.part2 > pingora-proxy-manager-0.1.3-arm64.tar
echo "3cec05a9a37749e1388e8b62af796c02df72086f3b5c334750d5af6b3a4b1155  pingora-proxy-manager-0.1.3-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.3.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.3
```

SHA-256:
- amd64 tarball: `68850f12065eb9c118437ed1ff4cbcb637ecd46e7e7dfb222ce4250c74dd7e4a`
- arm64 tarball: `3cec05a9a37749e1388e8b62af796c02df72086f3b5c334750d5af6b3a4b1155`
