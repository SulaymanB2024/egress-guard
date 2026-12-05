# Disposable arm64/amd64 lab, never published as an extension or installed on
# the host. Packages come from Debian; the run reports actual browser version.
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends chromium openssl ca-certificates fonts-liberation && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
ENV EG_WR_DISPOSABLE=1
ENTRYPOINT ["node","/lab/lab/managed/run.mjs"]
