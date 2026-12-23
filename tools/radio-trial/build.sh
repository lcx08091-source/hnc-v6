#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Explicit lab build. Not part of either OTA or the read-only compatibility probe.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
dest=$(realpath -m "${1:?output directory required}")
sdk="${ANDROID_HOME:?Android SDK required}"
jar="$sdk/platforms/android-34/android.jar"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
mkdir -p "$temp/classes" "$dest"
# javac 21 leaves captured parameters unnamed in Trial$1. D8 8.2 needs their names.
javac -source 8 -target 8 -parameters -encoding UTF-8 -bootclasspath "$jar" -d "$temp/classes" \
  tools/applabel/RadioPolicy.java tools/radio-trial/Trial.java
mapfile -t classes < <(find "$temp/classes" -name '*.class' | LC_ALL=C sort)
"$sdk/build-tools/34.0.0/d8" --release --min-api 29 --lib "$jar" --output "$temp" "${classes[@]}"
dexSha256=$(sha256sum <"$temp/classes.dex")
dexSha256=${dexSha256%% *}
[[ $dexSha256 =~ ^[0-9a-f]{64}$ ]]
(
  cd daemon/hnc_httpd
  CGO_ENABLED=0 GOOS=android GOARCH=arm64 GOARM64=v8.0 go build -mod=readonly \
    -tags hnc_trial_lab -buildvcs=false -trimpath \
    -ldflags="-s -w -buildid= -X main.trustedDEX=$dexSha256" \
    -o "$temp/reader" ./cmd/radiotrial
)
python3 tools/radio-trial/pack.py "$temp" "$dest/hnc_gt7_v65.sh"
(cd "$dest" && sha256sum hnc_gt7_v65.sh | tee hnc_gt7_v65.sh.sha256)
