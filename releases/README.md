# Prebuilt Docker images — v0.1.8

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.8) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.8.tar.part1 pingora-proxy-manager-0.1.8.tar.part2 > pingora-proxy-manager-0.1.8.tar
echo "4cebc50f06c4008c41de82db60cb9b33ef5e10ead1ee303ba315c6236a83e48f  pingora-proxy-manager-0.1.8.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.8-arm64.tar.part1 pingora-proxy-manager-0.1.8-arm64.tar.part2 > pingora-proxy-manager-0.1.8-arm64.tar
echo "5034f0102787f0d71cee3dbe35d87463ad52516c96a098f7309b31d1771023c1  pingora-proxy-manager-0.1.8-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.8.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.8
```

SHA-256:
- amd64 tarball: `4cebc50f06c4008c41de82db60cb9b33ef5e10ead1ee303ba315c6236a83e48f`
- arm64 tarball: `5034f0102787f0d71cee3dbe35d87463ad52516c96a098f7309b31d1771023c1`
