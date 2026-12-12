#!/usr/bin/env bash
# Stock-iOS release gate (spec test 8(b)). Run before each KyVault-backend release that touches
# sign-in or keys. Needs Docker and Go here, and SSH to a Mac with Xcode and an iOS 27.1 Simulator.
#   worker/e2e/ios-gate/run.sh [user@mac]        (default yoshi@192.168.1.140)
# The Mac builds the stock Bitwarden iOS app at the tag in IOS_TAG (unmodified) under ~/tools/ios-gate.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mac=${1:-yoshi@192.168.1.140}
tag=$(cat "$here/IOS_TAG")
ssh -o BatchMode=yes "$mac" 'mkdir -p ~/tools/ios-gate/runner'
scp -q -r "$here/mac/project.yml" "$here/mac/GateHost" "$here/mac/GateUITests" "$mac:tools/ios-gate/runner/"
scp -q "$here/mac/build-app.sh" "$here/mac/gate-mac.sh" "$mac:tools/ios-gate/"
if [ "$(ssh -o BatchMode=yes "$mac" 'cat ~/tools/ios-gate/app.tag 2>/dev/null')" != "$tag" ]; then
  ssh -o BatchMode=yes "$mac" "~/tools/ios-gate/build-app.sh $tag"
fi
cleanup() { ids=$(docker ps -aq --filter label=kyvault-e2e=1); if [ -n "$ids" ]; then docker rm -fv $ids >/dev/null; fi; }
trap cleanup EXIT
"$here/../cargo.sh" build --features sqlite,postgresql,s3,kye2e
# Pin this build: the shared target volume may be rebuilt by another run meanwhile.
bin=$(mktemp -d)
trap 'cleanup; rm -rf "$bin"' EXIT
docker run --rm -v kyvault-e2e-target:/target:ro -v "$bin":/out kyvault-e2e-rust:local cp /target/debug/vaultwarden /out/
export KYVAULT_E2E_BIN="$bin/vaultwarden"
docker pull -q postgres:18-alpine >/dev/null
docker pull -q rustfs/rustfs:1.0.3 >/dev/null
cd "$here/../.."
KYVAULT_E2E_PG=1 KYVAULT_IOS_GATE="$mac" GOWORK=off go test -count=1 -v -timeout 30m -run TestStockIOSGate ./e2e/
