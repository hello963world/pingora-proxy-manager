# Prebuilt Docker images — v0.1.0

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). Each tarball is split in two parts (GitHub API file-size
limit). Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.0.tar.part1 pingora-proxy-manager-0.1.0.tar.part2 > pingora-proxy-manager-0.1.0.tar
echo "ab395f1efea2336f334808f6914b5b9922a525ed1568001d4c3e817ae75d1b87  pingora-proxy-manager-0.1.0.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.0-arm64.tar.part1 pingora-proxy-manager-0.1.0-arm64.tar.part2 > pingora-proxy-manager-0.1.0-arm64.tar
echo "dab4085d0ffc17a47a465a335912e8de4aa8116e6af99bbe0716a1e3aec9ece8  pingora-proxy-manager-0.1.0-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.0.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.0
```

SHA-256:
- amd64 tarball: `ab395f1efea2336f334808f6914b5b9922a525ed1568001d4c3e817ae75d1b87`
- arm64 tarball: `dab4085d0ffc17a47a465a335912e8de4aa8116e6af99bbe0716a1e3aec9ece8`
