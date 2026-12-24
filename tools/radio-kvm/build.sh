#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out="${1:?output directory required}"
mkdir -p "$out"
out=$(realpath "$out")
sdk="${ANDROID_HOME:?Android SDK required}"
jar="$sdk/platforms/android-34/android.jar"
cc="${ANDROID_NDK_HOME:-$sdk/ndk/30.0.16248370}/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android28-clang"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/classes" "$work/dex"
javac -source 8 -target 8 -encoding UTF-8 -bootclasspath "$jar" -d "$work/classes" tools/applabel/*.java
mapfile -t classes < <(find "$work/classes" -name '*.class' | sort)
"$sdk/build-tools/34.0.0/d8" --release --min-api 21 --lib "$jar" --output "$work/dex" "${classes[@]}"
grep -aFq 'Lio/hnc/applabel/RadioCards;' "$work/dex/classes.dex"
grep -aFq 'Lio/hnc/applabel/RadioRanges;' "$work/dex/classes.dex"
cp "$work/dex/classes.dex" "$out/hnc_applabel.dex"
# Keep the diagnostic DEX separate from the production helper.
mkdir -p "$work/probe" "$work/diagnostics"
javac -source 8 -target 8 -bootclasspath "$jar" -d "$work/probe" tools/radio-kvm/PolicyProbe.java
"$sdk/build-tools/34.0.0/d8" --release --min-api 21 --lib "$jar" --output "$work/diagnostics" "$work/probe/io/hnc/avd/PolicyProbe.class"
cp "$work/diagnostics/classes.dex" "$out/probe.dex"
cd daemon/hnc_httpd
GOOS=android GOARCH=amd64 CGO_ENABLED=1 CC="$cc" go build -trimpath -ldflags="-s -w" -o "$out/hnc_httpd" .
GOOS=android GOARCH=amd64 CGO_ENABLED=1 CC="$cc" go test -tags hnc_avd -c -trimpath -ldflags='-s -w' -o "$out/hnc.test" .
sha256sum "$out/hnc.test" "$out/hnc_applabel.dex"
# Build the same standalone file used on physical devices. The AVD will
# exercise the Android path only, including unpacking and byte validation.
bash ../../tools/radio-probe/build.sh "$out"
