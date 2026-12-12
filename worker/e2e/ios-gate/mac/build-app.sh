#!/bin/zsh
# build-app.sh <tag>: the stock Bitwarden iOS app at <tag>, built for the Simulator, unmodified.
# Tools (Mint, XcodeGen, SwiftGen) and the build live under ~/tools/ios-gate only.
set -eu
tag=$1
G=~/tools/ios-gate
export MINT_PATH=$G/mint MINT_LINK_PATH=$G/bin PATH=$G/bin:$PATH CI=1
cd $G
if [[ ! -x bin/mint ]]; then
  [[ -d Mint ]] || git clone -q --depth 1 --branch 0.17.5 https://github.com/yonaskolb/Mint.git
  (cd Mint && swift build -c release --disable-sandbox)
  mkdir -p bin && cp Mint/.build/release/mint bin/
fi
if [[ "$(git -C bitwarden-ios describe --tags 2>/dev/null)" != "$tag" ]]; then
  rm -rf bitwarden-ios dd
  git clone -q --depth 1 --branch "$tag" https://github.com/bitwarden/ios.git bitwarden-ios
fi
cd bitwarden-ios
# Build phases run Sourcery and LicensePlist through mint; installed here, not inside a build
# phase, which would compile them against the iOS SDK. Package resolution can flake: retry.
for pkg in yonaskolb/xcodegen@2.44.1 SwiftGen/SwiftGen@6.6.3 krzysztofzablocki/Sourcery@2.3.0 mono0926/LicensePlist@3.27.2; do
  mint install $pkg || mint install $pkg
done
mint run xcodegen --spec project-bwk.yml
mint run xcodegen --spec project-pm.yml
# CI=1 skips the lint post-compile step; nothing else changes.
xcodebuild build -workspace Bitwarden.xcworkspace -scheme Bitwarden -configuration Debug \
  -destination 'generic/platform=iOS Simulator' -derivedDataPath $G/dd CODE_SIGNING_ALLOWED=NO -quiet
# The install copy leaves out the embedded Watch app: with no paired Watch Simulator,
# `simctl install` waits on it for ever. The iOS app itself is byte for byte the build.
rm -rf $G/app && mkdir $G/app
cp -R $G/dd/Build/Products/Debug-iphonesimulator/Bitwarden.app $G/app/
rm -rf $G/app/Bitwarden.app/Watch
echo "$tag" > $G/app.tag
echo "APP $G/app/Bitwarden.app"
