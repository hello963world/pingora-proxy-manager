# Prebuilt Docker images — v0.2.1

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). The one-command installer clones the repository and
builds the current source (0.2.1) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts. Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.2.1.tar.part1 pingora-proxy-manager-0.2.1.tar.part2 > pingora-proxy-manager-0.2.1.tar
echo "62c851fa072f032723768f90bc493479e245572ca578d77a23e2cf83113c4b6f  pingora-proxy-manager-0.2.1.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.2.1-arm64.tar.part1 pingora-proxy-manager-0.2.1-arm64.tar.part2 > pingora-proxy-manager-0.2.1-arm64.tar
echo "6b3131e082806019e4a3ed64eb00cf5c6af7ec444f885ac560d1f07434f3dbf5  pingora-proxy-manager-0.2.1-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.2.1.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.2.1
```

SHA-256:
- amd64 tarball: `62c851fa072f032723768f90bc493479e245572ca578d77a23e2cf83113c4b6f`
- arm64 tarball: `6b3131e082806019e4a3ed64eb00cf5c6af7ec444f885ac560d1f07434f3dbf5`
