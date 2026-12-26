# Prebuilt Docker images — v0.1.0

Two architectures: **linux/amd64** and **linux/arm64** (Raspberry Pi 4/5,
ARM servers). Note: the one-command installer does NOT use these
tarballs — it clones the repository and builds the current source
(0.1.1) itself:

```sh
curl -fsSL https://raw.githubusercontent.com/hello963world/pingora-proxy-manager/main/install.sh | sh
```

Manual: each tarball is split in two parts (GitHub API file-size limit).
Join, verify, load:

```sh
# amd64
cat pingora-proxy-manager-0.1.0.tar.part1 pingora-proxy-manager-0.1.0.tar.part2 > pingora-proxy-manager-0.1.0.tar
echo "db3a01dec2d969b069806e66a40a5e73f236c25aad6dae8e7cce699a7ee8cf5b  pingora-proxy-manager-0.1.0.tar" | sha256sum -c

# arm64
cat pingora-proxy-manager-0.1.0-arm64.tar.part1 pingora-proxy-manager-0.1.0-arm64.tar.part2 > pingora-proxy-manager-0.1.0-arm64.tar
echo "490de318c266f2424425b5e320c4b1dc64d5ddc7a57c67ecbf6fc8bc50bfa161  pingora-proxy-manager-0.1.0-arm64.tar" | sha256sum -c

docker load -i pingora-proxy-manager-0.1.0.tar        # or the -arm64 tarball
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.0
```

SHA-256:
- amd64 tarball: `db3a01dec2d969b069806e66a40a5e73f236c25aad6dae8e7cce699a7ee8cf5b`
- arm64 tarball: `490de318c266f2424425b5e320c4b1dc64d5ddc7a57c67ecbf6fc8bc50bfa161`
