# Prebuilt Docker images — v0.1.6

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.6) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.6.tar.part1 pingora-proxy-manager-0.1.6.tar.part2 > pingora-proxy-manager-0.1.6.tar
echo "1fabd28ba726d870574a32c53f3748012422d4353bb91a257cfc8923384146be  pingora-proxy-manager-0.1.6.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.6-arm64.tar.part1 pingora-proxy-manager-0.1.6-arm64.tar.part2 > pingora-proxy-manager-0.1.6-arm64.tar
echo "d4ca424616aa82de2ae79d94f9568d2032572f3b24be4261ab5252b9abebac8e  pingora-proxy-manager-0.1.6-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.6.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.6
```

SHA-256:
- amd64 tarball: `1fabd28ba726d870574a32c53f3748012422d4353bb91a257cfc8923384146be`
- arm64 tarball: `d4ca424616aa82de2ae79d94f9568d2032572f3b24be4261ab5252b9abebac8e`
