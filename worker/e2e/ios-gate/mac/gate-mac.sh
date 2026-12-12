#!/bin/zsh
# Mac side of the stock-iOS gate (worker/e2e/ios_gate_test.go). Everything lives in ~/tools/ios-gate.
#   gate-mac.sh setup            < ca.pem   new Simulator, trusts the CA, prints its UDID last
#   gate-mac.sh case <udid> <case> <server> <email> <password> <item>
#   gate-mac.sh teardown <udid>
set -eu
G=~/tools/ios-gate
APP=$G/app/Bitwarden.app
export MINT_PATH=$G/mint MINT_LINK_PATH=$G/bin PATH=$G/bin:$PATH
case $1 in
setup)
  # XCUITest needs Developer Mode; without it xcodebuild waits for a GUI authorization for ever.
  if ! DevToolsSecurity -status | grep -q enabled; then
    echo "Developer Mode is off on this Mac: run 'sudo DevToolsSecurity -enable' once, then rerun." >&2
    exit 2
  fi
  cat > $G/ca.pem
  rt=$(xcrun simctl list runtimes | awk '/iOS 27.1/ {print $NF}' | tail -1)
  udid=$(xcrun simctl create ky-ios-gate-$$ "${GATE_DEVICE:-iPhone Duo}" "$rt")
  xcrun simctl boot $udid
  xcrun simctl bootstatus $udid -b >/dev/null
  xcrun simctl keychain $udid add-root-cert $G/ca.pem
  (cd $G/runner && xcodegen generate -q && xcodebuild build-for-testing -project IOSGate.xcodeproj -scheme GateUITests \
     -destination "id=$udid" -derivedDataPath $G/runner-dd -quiet)
  echo $udid
  ;;
case)
  udid=$2; mkdir -p $G/results
  # A fresh install per case: no account or keychain state carries over.
  # (simctl uninstall hangs when the app is not installed.)
  if xcrun simctl get_app_container $udid com.8bit.bitwarden >/dev/null 2>&1; then
    xcrun simctl uninstall $udid com.8bit.bitwarden
  fi
  xcrun simctl install $udid $APP
  rc=0
  TEST_RUNNER_GATE_CASE=$3 TEST_RUNNER_GATE_SERVER=$4 TEST_RUNNER_GATE_EMAIL=$5 TEST_RUNNER_GATE_PASSWORD=$6 \
  TEST_RUNNER_GATE_ITEM=$7 xcodebuild test-without-building -project $G/runner/IOSGate.xcodeproj -scheme GateUITests \
    -destination "id=$udid" -derivedDataPath $G/runner-dd -resultBundlePath $G/results/$3-$(date +%s).xcresult \
    > $G/results/$3.log 2>&1 || rc=$?
  grep -E "^GATE |error:|failed|TEST (SUCCEEDED|FAILED)|not shown" $G/results/$3.log || true
  exit $rc
  ;;
teardown)
  xcrun simctl shutdown $2 2>/dev/null || true
  xcrun simctl delete $2
  ;;
esac
