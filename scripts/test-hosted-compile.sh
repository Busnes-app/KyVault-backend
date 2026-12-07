#!/usr/bin/env bash
# Proves scripts/hosted-compile.sh caps cargo parallelism and keeps offline reproducible flags,
# and fails if the CARGO_BUILD_JOBS cap is removed or invalid.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
script="$repo/scripts/hosted-compile.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

bash -n "$script"

mkdir -p "$work/bin" "$work/src" "$work/out" "$work/cargo"
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'ARGS=%s\nJOBS=%s\nINC=%s\nFLAGS=%s\nEPOCH=%s\n' \
  "$*" "${CARGO_BUILD_JOBS:-<unset>}" "${CARGO_INCREMENTAL:-<unset>}" \
  "${RUSTFLAGS:-<unset>}" "${SOURCE_DATE_EPOCH:-<unset>}" >"$FAKE_LOG"
mkdir -p target/release
printf 'fake-vaultwarden-binary' >target/release/vaultwarden
EOF
cat >"$work/bin/chown" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$work/bin/cargo" "$work/bin/chown"

run_case() {
  local s=$1
  shift
  rm -rf "$work/src/target" "$work/out/vaultwarden" "$work/log"
  env -u CARGO_BUILD_JOBS "$@" PATH="$work/bin:$PATH" CARGO_HOME="$work/cargo" \
    HOSTED_SRC="$work/src" HOSTED_OUT="$work/out" FAKE_LOG="$work/log" \
    bash "$s"
}

# 1. Default run caps CARGO_BUILD_JOBS=1 and preserves deterministic offline flags.
run_case "$script" >/dev/null
grep -qxF 'ARGS=build --frozen --offline --release --features postgresql,s3,hosted' "$work/log"
grep -qxF 'JOBS=1' "$work/log"
grep -qxF 'INC=0' "$work/log"
grep -qxF "FLAGS=--remap-path-prefix=/app=/build --remap-path-prefix=$work/cargo=/cargo" "$work/log"
test -x "$work/out/vaultwarden"

# 2. Explicit valid override is honoured.
run_case "$script" CARGO_BUILD_JOBS=2 >/dev/null
grep -qxF 'JOBS=2' "$work/log"

# 3. Invalid CARGO_BUILD_JOBS values are refused before cargo runs.
for bad in 0 -1 abc; do
  if run_case "$script" CARGO_BUILD_JOBS="$bad" >/dev/null 2>&1; then
    echo "FAIL: accepted invalid CARGO_BUILD_JOBS=$bad" >&2
    exit 1
  fi
  test ! -e "$work/log" || { echo "FAIL: cargo ran with invalid CARGO_BUILD_JOBS=$bad" >&2; exit 1; }
done

# 4. Mutation proof: removing the CARGO_BUILD_JOBS cap leaves it unset (caught by check 1).
grep -v 'CARGO_BUILD_JOBS' "$script" >"$work/uncapped.sh"
run_case "$work/uncapped.sh" >/dev/null
grep -qxF 'JOBS=<unset>' "$work/log"

echo "test-hosted-compile: default cap=1, override, invalid-value refusal, and uncapped mutation verified"
