#!/usr/bin/env bash
# Proves scripts/hosted-compile.sh pins bounded-memory offline reproducible build flags
# (CARGO_BUILD_JOBS=1, lto=off, codegen-units=32) and Cargo.toml does not enable high-memory
# diesel wide-table features (64/128-column-tables), failing if any guard is removed or invalid.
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
printf 'ARGS=%s\nJOBS=%s\nINC=%s\nLTO=%s\nCGU=%s\nFLAGS=%s\nEPOCH=%s\n' \
  "$*" "${CARGO_BUILD_JOBS:-<unset>}" "${CARGO_INCREMENTAL:-<unset>}" \
  "${CARGO_PROFILE_RELEASE_LTO:-<unset>}" "${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-<unset>}" \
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
  env -u CARGO_BUILD_JOBS -u CARGO_PROFILE_RELEASE_LTO -u CARGO_PROFILE_RELEASE_CODEGEN_UNITS \
    "$@" PATH="$work/bin:$PATH" CARGO_HOME="$work/cargo" \
    HOSTED_SRC="$work/src" HOSTED_OUT="$work/out" FAKE_LOG="$work/log" \
    bash "$s"
}

# 1. Default run caps CARGO_BUILD_JOBS=1, pins lto=off and codegen-units=32, and preserves deterministic offline flags.
run_case "$script" >/dev/null
grep -qxF 'ARGS=build --frozen --offline --release --features postgresql,s3,hosted' "$work/log"
grep -qxF 'JOBS=1' "$work/log"
grep -qxF 'INC=0' "$work/log"
grep -qxF 'LTO=off' "$work/log"
grep -qxF 'CGU=32' "$work/log"
grep -qxF "FLAGS=--remap-path-prefix=/app=/build --remap-path-prefix=$work/cargo=/cargo" "$work/log"
test -x "$work/out/vaultwarden"

# 2. Explicit valid CARGO_BUILD_JOBS override is honoured, while ambient LTO/CGU env cannot cause drift.
run_case "$script" CARGO_BUILD_JOBS=2 CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 >/dev/null
grep -qxF 'JOBS=2' "$work/log"
grep -qxF 'LTO=off' "$work/log"
grep -qxF 'CGU=32' "$work/log"

# 3. Invalid CARGO_BUILD_JOBS values are refused before cargo runs.
for bad in 0 -1 abc; do
  if run_case "$script" CARGO_BUILD_JOBS="$bad" >/dev/null 2>&1; then
    echo "FAIL: accepted invalid CARGO_BUILD_JOBS=$bad" >&2
    exit 1
  fi
  test ! -e "$work/log" || { echo "FAIL: cargo ran with invalid CARGO_BUILD_JOBS=$bad" >&2; exit 1; }
done

# 4. Mutation proofs: removing any memory-bound setting leaves it unset (caught by check 1).
grep -v 'CARGO_BUILD_JOBS' "$script" >"$work/uncapped-jobs.sh"
run_case "$work/uncapped-jobs.sh" >/dev/null
grep -qxF 'JOBS=<unset>' "$work/log"

grep -v 'CARGO_PROFILE_RELEASE_LTO' "$script" >"$work/uncapped-lto.sh"
run_case "$work/uncapped-lto.sh" >/dev/null
grep -qxF 'LTO=<unset>' "$work/log"

grep -v 'CARGO_PROFILE_RELEASE_CODEGEN_UNITS' "$script" >"$work/uncapped-cgu.sh"
run_case "$work/uncapped-cgu.sh" >/dev/null
grep -qxF 'CGU=<unset>' "$work/log"

# 5. Cargo.toml must not enable diesel 64/128-column-tables (diesel alone peaks at ~3.3 GiB with 64-column-tables).
check_diesel_features() {
  python3 - "$1" <<'PY'
import sys, tomllib
d = tomllib.load(open(sys.argv[1], "rb")).get("dependencies", {}).get("diesel", {})
feats = d.get("features", []) if isinstance(d, dict) else []
bad = [f for f in feats if f in ("64-column-tables", "128-column-tables", "huge-tables")]
if bad:
    sys.exit("ERROR: diesel wide-table features exceed 4 GB runner budget: " + ", ".join(bad))
PY
}
check_diesel_features "$repo/Cargo.toml"

# Mutation proof: re-adding 64-column-tables is caught.
sed 's/"numeric"\]/"numeric", "64-column-tables"]/' "$repo/Cargo.toml" >"$work/Cargo.bad.toml"
if check_diesel_features "$work/Cargo.bad.toml" 2>/dev/null; then
  echo "FAIL: diesel feature guard accepted 64-column-tables" >&2
  exit 1
fi

echo "test-hosted-compile: jobs=1, pinned lto=off/cgu=32, invalid-value refusal, diesel feature guard, and mutations verified"
