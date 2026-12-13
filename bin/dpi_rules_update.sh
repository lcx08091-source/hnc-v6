#!/system/bin/sh
# dpi_rules_update.sh — DPI 在线更新命令行入口，与 WebUI 共用下载、校验和安装逻辑。
# HNC 随模块安装 hnc_httpd，单次命令在 PID 文件、端口和后台线程初始化前退出。
HNC_DIR=${HNC_DIR:-${HNC:-/data/local/hnc}}
case "${1:-}" in
    --check) mode=check ;;
    --install) mode=install ;;
    *) echo "usage: $0 --check | --install" >&2; exit 2 ;;
esac
httpd="$HNC_DIR/daemon/hnc_httpd/hnc_httpd"
if [ ! -x "$httpd" ]; then
    echo "ERR: 缺少可执行的 hnc_httpd，无法校验在线规则" >&2
    exit 1
fi
exec "$httpd" -hnc-dir "$HNC_DIR" -dpi-rules-update "$mode"
