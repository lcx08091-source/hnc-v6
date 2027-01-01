#!/usr/bin/env bash
# 枚举、编译和检查使用同一个 Android 目标。只在宿主机检查文件，不执行目标程序。
set -euo pipefail
cd "$(dirname "$0")/.."
export CC="${ANDROID_NDK:?请先设置 ANDROID_NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi28-clang"
[[ -x $CC ]] || { echo "找不到 ARMv7 编译器 $CC" >&2; exit 1; }
export GOOS=android GOARCH=arm GOARM=7 CGO_ENABLED=1 GOWORK=off LC_ALL=C
export GOFLAGS="${GOFLAGS:-} -mod=readonly"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hnc-armv7.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
for dir in daemon/hnc_httpd src/dpid; do
    (
        cd "$dir"
        CGO_ENABLED=0 GOOS=linux go vet ./...
        go vet ./...
        go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./... > "$tmp/packages" || {
            echo "$dir ARMv7 测试包枚举失败" >&2
            exit 1
        }
        [[ -s $tmp/packages ]] || { echo "$dir 没有测试包" >&2; exit 1; }
        cat "$tmp/packages" >> "$tmp/expected"
        while IFS= read -r pkg; do
            [[ -n $pkg && /$pkg/ != */../* ]] || exit 1
            echo "ARMv7 $pkg"
            out="$tmp/bin/$pkg.test"
            mkdir -p "$(dirname "$out")"
            go test -c -o "$out" "$pkg" </dev/null
            [[ -s $out ]] || { echo "$pkg 缺少测试二进制" >&2; exit 1; }
            file "$out" | grep -q "ELF 32-bit LSB .*ARM, EABI5" || {
                echo "$pkg 不是 ARMv7 测试二进制" >&2
                exit 1
            }
        done < "$tmp/packages"
    )
done

# 以导入路径保留目录层次，避免不同包名替换分隔符后覆盖同一文件。
sort -o "$tmp/expected" "$tmp/expected"
find "$tmp/bin" -type f -name '*.test' -printf '%P\n' | sed 's/\.test$//' | sort > "$tmp/actual"
diff -u "$tmp/expected" "$tmp/actual"
echo "OK: GOOS=android GOARCH=arm GOARM=7 $(wc -l < "$tmp/actual") 个测试包均通过 vet、编译和 ELF 检查"
