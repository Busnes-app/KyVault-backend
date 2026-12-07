#!/usr/bin/env bash
# Offline, reproducible compile of the private `hosted` binary (ky-kubernetes docs/HOSTED-BUILD.md).
# Runs inside the `hosted-deps` stage of docker/Dockerfile.debian, never in a public image:
#   docker buildx build -f docker/Dockerfile.debian --target hosted-deps --load -t <tag> .
#   docker run --rm --network none -v <outdir>:/out <tag> /app/scripts/hosted-compile.sh
# The features match MULTI_TENANCY.md: multi mode needs PostgreSQL and S3.
set -euo pipefail
src="${HOSTED_SRC:-/app}"
out="${HOSTED_OUT:-/out}"
cd "$src"

# Same source and image give the same bytes: no host paths, no wall clock.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
export CARGO_INCREMENTAL=0
# Cap cargo parallelism to 1 so heavy rustc processes never share RAM; job count does not change
# output bytes. Pin release LTO off and 32 codegen units so the hosted build fits inside a 4 GB
# no-swap runner VM (peak cgroup ~2.6 GiB, vaultwarden RSS ~2.9 GiB vs >4 GiB with fat LTO / cgu=1)
# while keeping opt-level=3, strip=debuginfo, and byte-reproducible output across hosts.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
[[ $CARGO_BUILD_JOBS =~ ^[1-9][0-9]*$ ]] || { echo "ERROR: CARGO_BUILD_JOBS must be a positive integer: $CARGO_BUILD_JOBS" >&2; exit 1; }
export CARGO_PROFILE_RELEASE_LTO=off
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=32
export RUSTFLAGS="--remap-path-prefix=/app=/build --remap-path-prefix=${CARGO_HOME}=/cargo"

cargo build --frozen --offline --release --features postgresql,s3,hosted
install -m 0755 target/release/vaultwarden "$out/vaultwarden"
chown "$(stat -c %u:%g "$out")" "$out/vaultwarden"
sha256sum "$out/vaultwarden"
