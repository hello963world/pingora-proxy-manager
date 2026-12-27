# Prebuilt Docker images — v0.1.4

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.4) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.4.tar.part1 pingora-proxy-manager-0.1.4.tar.part2 > pingora-proxy-manager-0.1.4.tar
echo "c7684b8e86009f883004a03bc0a1e1f87f56337dda937dee1a20d3eda9296c64  pingora-proxy-manager-0.1.4.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.4-arm64.tar.part1 pingora-proxy-manager-0.1.4-arm64.tar.part2 > pingora-proxy-manager-0.1.4-arm64.tar
echo "a357d434d80dd247afc7d4bbd064acfc60603cf1211b8009d5065f510e659f8e  pingora-proxy-manager-0.1.4-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.4.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.4
```

SHA-256:
- amd64 tarball: `c7684b8e86009f883004a03bc0a1e1f87f56337dda937dee1a20d3eda9296c64`
- arm64 tarball: `a357d434d80dd247afc7d4bbd064acfc60603cf1211b8009d5065f510e659f8e`
