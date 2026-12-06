#!/usr/bin/env bash
# Offline, reproducible compile of the private `hosted` binary (ky-kubernetes docs/HOSTED-BUILD.md).
# Runs inside the `hosted-deps` stage of docker/Dockerfile.debian, never in a public image:
#   docker buildx build -f docker/Dockerfile.debian --target hosted-deps --load -t <tag> .
#   docker run --rm --network none -v <outdir>:/out <tag> /app/scripts/hosted-compile.sh
# The features match MULTI_TENANCY.md: multi mode needs PostgreSQL and S3.
set -euo pipefail
cd /app

# Same source and image give the same bytes: no host paths, no wall clock.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="--remap-path-prefix=/app=/build --remap-path-prefix=${CARGO_HOME}=/cargo"

cargo build --frozen --offline --release --features postgresql,s3,hosted
install -m 0755 target/release/vaultwarden /out/vaultwarden
chown "$(stat -c %u:%g /out)" /out/vaultwarden
sha256sum /out/vaultwarden
