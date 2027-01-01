#!/system/bin/sh
# 最小 Shell 模块夹具也从安装前的文件计算清单；有覆盖层则同时构造另一 ABI 的清单。
fixture_runtime_manifest() (
    root=$1
    [ -f "$root/bin/hnc_pkg_abi" ] || exit 0
    mkdir -p "$root/webroot/js" "$root/daemon/hnc_httpd"
    for path in bin/hnc_manifest.sh bin/hnc_runtime_sync.sh bin/hnc_rollback.sh; do
        cp "$HNC_REPO_ROOT/$path" "$root/$path" || exit 1
    done
    for path in webroot/index.html webroot/js/core.js daemon/hnc_httpd/hnc_httpd \
            bin/hnc_dpid bin/hnc_watchdog bin/hnc_launcher bin/fork_probe bin/hotspotd bin/hnc_ipc \
            bin/mdns_resolve bin/hnc_tc_ingress bin/hnc_clsact_ctl bin/hnc_clsact.o bin/hnc_applabel.dex; do
        [ -f "$root/$path" ] || echo "fixture $path" > "$root/$path"
    done
    if [ ! -f "$root/module.prop" ]; then
        printf 'id=hotspot_net_ctl\nversionCode=123\n' > "$root/module.prop"
    fi
    cd "$root" || exit 1
    prop=$(sed '/^updateJson=/d' module.prop | sha256sum)
    code=$(sed -n 's/^versionCode=//p' module.prop)
    body="$HNC_TEST_DIR/manifest.body"
    for folder in bin bin/arm64-v8a bin/armeabi-v7a; do
        [ -d "$folder" ] || continue
        if [ "$folder" = bin ]; then abi=$(cat bin/hnc_pkg_abi); else abi=${folder##*/}; fi
        echo "$abi" > "$HNC_TEST_DIR/marker"
        for name in bin/* webroot/index.html webroot/js/core.js daemon/hnc_httpd/hnc_httpd; do
            [ -f "$name" ] && [ "$name" != bin/hnc_runtime.manifest ] || continue
            src=$name
            case "$name" in
                bin/hnc_pkg_abi) src="$HNC_TEST_DIR/marker" ;;
                bin/*|daemon/*) [ ! -f "$folder/${name##*/}" ] || src="$folder/${name##*/}" ;;
            esac
            sha=$(sha256sum "$src") || exit 1
            printf '%s %s %s\n' "$(stat -c %s "$src")" "${sha%% *}" "$name"
        done > "$body"
        sha=$(sha256sum "$body") || exit 1
        {
            printf 'hnc-runtime-v1 %s %s %s %s\n' "$abi" "$code" "${prop%% *}" "${sha%% *}"
            cat "$body"
        } > "$folder/hnc_runtime.manifest"
    done
)
