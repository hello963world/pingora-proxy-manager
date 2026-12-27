# Prebuilt Docker images — v0.1.5

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.1.5) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.5.tar.part1 pingora-proxy-manager-0.1.5.tar.part2 > pingora-proxy-manager-0.1.5.tar
echo "bde2e6a746419c327e6a623223da681c49d09316cfd822b1a4286af24343402a  pingora-proxy-manager-0.1.5.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.5-arm64.tar.part1 pingora-proxy-manager-0.1.5-arm64.tar.part2 > pingora-proxy-manager-0.1.5-arm64.tar
echo "ef4c55a38896840e3fbf308391f8eb7959bfe76009b99603e4850f861e6838f7  pingora-proxy-manager-0.1.5-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.5.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.5
```

SHA-256:
- amd64 tarball: `bde2e6a746419c327e6a623223da681c49d09316cfd822b1a4286af24343402a`
- arm64 tarball: `ef4c55a38896840e3fbf308391f8eb7959bfe76009b99603e4850f861e6838f7`
