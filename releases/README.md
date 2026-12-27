# Prebuilt Docker images — v0.1.9

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.9) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.9.tar.part1 pingora-proxy-manager-0.1.9.tar.part2 > pingora-proxy-manager-0.1.9.tar
echo "730bfcc9fe0f7d334d27e9897fd6040b863e7959b197a45e51f73eb3d99d82a9  pingora-proxy-manager-0.1.9.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.9-arm64.tar.part1 pingora-proxy-manager-0.1.9-arm64.tar.part2 > pingora-proxy-manager-0.1.9-arm64.tar
echo "0242551c63ebb293c4c2cd09b512c3e8926c34780de29ee3166fd749b608b912  pingora-proxy-manager-0.1.9-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.9.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.9
```

SHA-256:
- amd64 tarball: `730bfcc9fe0f7d334d27e9897fd6040b863e7959b197a45e51f73eb3d99d82a9`
- arm64 tarball: `0242551c63ebb293c4c2cd09b512c3e8926c34780de29ee3166fd749b608b912`
