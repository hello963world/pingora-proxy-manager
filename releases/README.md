# Prebuilt Docker images — v0.2.3

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.2.3) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.2.3.tar.part1 pingora-proxy-manager-0.2.3.tar.part2 > pingora-proxy-manager-0.2.3.tar
echo "e13675e0952bebfd977f12b742b226de39b63dd8a04ec03c2a5b9cc69ea8875a  pingora-proxy-manager-0.2.3.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.2.3-arm64.tar.part1 pingora-proxy-manager-0.2.3-arm64.tar.part2 > pingora-proxy-manager-0.2.3-arm64.tar
echo "935f13a8149ef11d1c7b13fad496ea5a1da6527140db734288b700becf793f63  pingora-proxy-manager-0.2.3-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.2.3.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.2.3
```

SHA-256:
- amd64 tarball: `e13675e0952bebfd977f12b742b226de39b63dd8a04ec03c2a5b9cc69ea8875a`
- arm64 tarball: `935f13a8149ef11d1c7b13fad496ea5a1da6527140db734288b700becf793f63`
