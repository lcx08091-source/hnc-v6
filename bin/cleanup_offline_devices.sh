#!/system/bin/sh
# HNC-OFFLINE-V1
# 网页默认仅隐藏，撤销规则由后端逐台携带用户确认的配置代次调用。
# 旧的无参及 --include-with-rules 入口无法证明范围，不再执行。
[ -z "$HNC_SKIP_PATH_HARDENING" ] && [ -z "$HNC_TEST_MODE" ] && \
    export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
[ "$#" = 3 ] && [ "$1" = --confirmed-offline-v1 ] || exit 2
HNC_DIR=${HNC_DIR:-/data/local/hnc}
worker="$HNC_DIR/bin/cleanup_stale_rules.sh"
# 禁止在升级未完成时把旧的全量 TTL 脚本当成单设备工作进程。
[ -f "$worker" ] && [ ! -L "$worker" ] && grep -qx '# HNC-OFFLINE-V1' "$worker" || exit 8
exec sh "$worker" "$@"
