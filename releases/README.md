# Prebuilt Docker image — v0.1.0 (linux/amd64)

The image tarball is split in two parts (GitHub API file-size limit).
Join and load:

```sh
cat pingora-proxy-manager-0.1.0.tar.part1 pingora-proxy-manager-0.1.0.tar.part2 > pingora-proxy-manager-0.1.0.tar
echo "ab395f1efea2336f334808f6914b5b9922a525ed1568001d4c3e817ae75d1b87  pingora-proxy-manager-0.1.0.tar" | sha256sum -c
docker load -i pingora-proxy-manager-0.1.0.tar
docker run -d --name ppm --restart unless-stopped \
  -p 80:80 -p 443:443 -p 127.0.0.1:81:81 \
  -v ppm-data:/data \
  -e PPM_ACME_EMAIL=you@example.com \
  pingora-proxy-manager:0.1.0
```

SHA-256 of the joined tarball: `ab395f1efea2336f334808f6914b5b9922a525ed1568001d4c3e817ae75d1b87`
