#!/bin/sh
# 复用 HNC 的 netns 入口。只在临时副本增加本套测试模式。
set -eu
umask 077
case "${3:-dual}" in
    4|6|dual) ;;
    *) echo "协议族应为 4、6 或 dual" >&2; exit 2 ;;
esac
if [ "$(id -u)" -eq 0 ] || [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "普通用户运行 ./test/sim/aggregate621/run.sh <源码目录> <新报告目录> [4|6|dual]" >&2
    exit 2
fi
src=$(realpath "$1")
out=$(realpath -m "$2")
lab=$(realpath "${HNC_NETNS_DIR:-$src/tools/netns}")
here=$(cd "$(dirname "$0")" && pwd)
[ -x "$lab/run.sh" ] && [ -f "$lab/enter.sh" ] && [ -f "$lab/measure.py" ] && [ -f "$lab/sandbox.py" ] ||
    { echo "请用 HNC_NETNS_DIR 指定 Dev 的 tools/netns" >&2; exit 2; }
[ -d "$(dirname "$out")" ] && [ ! -e "$out" ] && [ ! -L "$out" ] || { echo "需要全新输出目录" >&2; exit 2; }
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
mkdir -p "$dir/tools"
for entry in bin daemon src module.prop data webroot; do
    cp -a --reflink=auto "$src/$entry" "$dir/"
done
cp -aL "$lab" "$dir/tools/netns"
cd "$dir/tools/netns"
grep -Fq '^(smoke|' run.sh || { echo "不兼容的 netns 入口" >&2; exit 2; }
sed -i 's/\^(smoke|/^(aggregate621-4|aggregate621-6|aggregate621-dual|smoke|/g' run.sh
cp "$here/aggregate.py" "$here/aggregate_check.py" ./
sed -i '/^    run(sys.argv\[1\])$/i\    if sys.argv[1].startswith("aggregate621-"):\n        import aggregate\n        aggregate.run(sys.argv[1])\n        sys.exit(0)' run.py
grep -Fq 'aggregate.run(sys.argv[1])' run.py
cd "$dir"
./tools/netns/run.sh "$out" "aggregate621-${3:-dual}"
