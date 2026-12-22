#!/usr/bin/env bash
# Build from the exact production preference helper and Go read-only decoder.
set -euo pipefail
cd "$(dirname "$0")/../.."
dest=$(realpath -m "${1:?output directory required}")
sdk="${ANDROID_HOME:?Android SDK required}"
jar="$sdk/platforms/android-34/android.jar"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
mkdir -p "$temp/classes" "$dest"
javac -source 8 -target 8 -encoding UTF-8 -bootclasspath "$jar" -d "$temp/classes" tools/applabel/RadioPolicy.java
"$sdk/build-tools/34.0.0/d8" --release --min-api 29 --lib "$jar" --output "$temp" "$temp"/classes/io/hnc/applabel/*.class
(
  cd daemon/hnc_httpd
  CGO_ENABLED=0 GOOS=android GOARCH=arm64 GOARM64=v8.0 go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$temp/reader" ./cmd/radiocheck
)
python3 tools/radio-probe/pack.py "$temp" "$dest/hnc_radio_v63.sh"
(cd "$dest" && sha256sum hnc_radio_v63.sh | tee hnc_radio_v63.sh.sha256)
