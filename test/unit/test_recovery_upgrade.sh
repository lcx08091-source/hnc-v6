#!/system/bin/sh
# 故障注入使用私有目录，不创建真实服务，所有 pid 文件均不存在。
upr_script="$HNC_REPO_ROOT/bin/hnc_rollback.sh"
upr_seed() {
    upr_mod="$HNC_TEST_DIR/upr-mod"
    upr_home="$HNC_TEST_DIR/upr-home"
    rm -rf "$upr_mod" "$upr_home"
    mkdir -p "$upr_mod/bin" "$upr_home/bin" "$upr_home/daemon/hnc_httpd" "$upr_home/webroot" "$upr_home/data" "$upr_home/run"
    echo 'versionCode=6019301' > "$upr_mod/module.prop"
    echo '6010001' > "$upr_home/data/runtime_version"
    echo 'old-bin' > "$upr_home/bin/hnc_watchdog"
    echo 'old-web' > "$upr_home/webroot/index.html"
    echo 'old-httpd' > "$upr_home/daemon/hnc_httpd/hnc_httpd"
    echo '{"devices":{},"state":"old"}' > "$upr_home/data/rules.json"
    echo 'do-not-touch' > "$HNC_TEST_DIR/untouched"
    printf '%s\n' 'pidfile_pid_matches(){ return 1; }' 'rb_port_listening(){ return 1; }' > "$upr_home/stub.sh"
}
upr_pack() {
    HNC_TEST_MODE=1 HNC_RB_LOG="$HNC_TEST_DIR/upr.log" sh "$upr_script" snapshot "$upr_mod" "$upr_home"
}
upr_fault() {
    echo 'new-bin' > "$upr_home/bin/hnc_watchdog"
    echo '{"devices":{},"state":"new"}' > "$upr_home/data/rules.json"
    echo '5' > "$upr_home/data/rollback.failstreak"
    HNC_TEST_MODE=1 HNC_RB_STUB="$upr_home/stub.sh" HNC_RB_LOG="$HNC_TEST_DIR/upr.log" sh "$upr_script" observe "$upr_home"
}

test_start "rollback: empty runtime trees must not replace a usable snapshot"
upr_seed
upr_pack
rm -f "$upr_home/data/rollback.observing"
echo '6010100' > "$upr_home/data/runtime_version"
rm -f "$upr_home/daemon/hnc_httpd/hnc_httpd" "$upr_home/webroot/index.html"
upr_pack
[ "$(cat "$upr_home/.prev/version")" = 6010001 ] && [ -s "$upr_home/.prev/webroot/index.html" ] && \
    [ ! -f "$upr_home/data/rollback.observing" ] && test_pass || test_fail "empty upgrade replaced previous runtime"

test_start "rollback: configuration symlink must not enter the snapshot"
upr_seed
ln -s "$HNC_TEST_DIR/untouched" "$upr_home/data/self_policy.json"
upr_pack
[ ! -L "$upr_home/.prev/data_cfg/self_policy.json" ] && \
    [ ! -f "$upr_home/data/rollback.observing" ] && test_pass || test_fail "symlink entered observed snapshot"

test_start "rollback: reject linked runtime input and leave active files intact"
upr_seed
upr_pack
rm -f "$upr_home/.prev/webroot/index.html"
ln -s "$HNC_TEST_DIR/untouched" "$upr_home/.prev/webroot/index.html"
upr_fault; upr_rc=$?
[ "$upr_rc" != 9 ] && [ "$(cat "$upr_home/bin/hnc_watchdog")" = new-bin ] && \
    [ ! -f "$upr_home/data/rollback.pinned" ] && \
    [ "$(cat "$HNC_TEST_DIR/untouched")" = do-not-touch ] && test_pass || test_fail "broken snapshot announced as restored"

test_start "rollback: a failed staging copy cannot leave a mixed release or pin it"
upr_seed
upr_pack
mkdir -p "$upr_mod/shims"
upr_cp=$(command -v cp)
cat > "$upr_mod/shims/cp" <<EOF_CP
#!/bin/sh
case "\$*" in *".prev/daemon"*) exit 1 ;; esac
exec "$upr_cp" "\$@"
EOF_CP
chmod 755 "$upr_mod/shims/cp"
PATH="$upr_mod/shims:$PATH" upr_fault; upr_rc=$?
[ "$upr_rc" != 9 ] && [ "$(cat "$upr_home/bin/hnc_watchdog")" = new-bin ] && \
    [ "$(cat "$upr_home/data/runtime_version")" = 6019301 ] && [ ! -f "$upr_home/data/rollback.pinned" ] && \
    grep -q '"state":"new"' "$upr_home/data/rules.json" && test_pass || test_fail "partial staging pinned or changed runtime"

test_start "rollback: config destination links and directory targets must not be replaced"
upr_seed
echo '{"saved":true}' > "$upr_home/data/self_policy.json"
upr_pack
rm -f "$upr_home/data/self_policy.json"
ln -s "$HNC_TEST_DIR/untouched" "$upr_home/data/self_policy.json"
upr_fault; upr_rc=$?
[ "$upr_rc" != 9 ] && [ -L "$upr_home/data/self_policy.json" ] && \
    [ "$(cat "$HNC_TEST_DIR/untouched")" = do-not-touch ] && [ ! -e "$upr_home/data/rollback.pinned" ] && \
    grep -q '"state":"new"' "$upr_home/data/rules.json" && test_pass || test_fail "invalid config destination accepted"

test_start "rollback: metadata symlink must not redirect status output"
upr_seed
ln -s "$HNC_TEST_DIR/untouched" "$upr_home/data/runtime_version.tmp"
upr_pack
[ "$(cat "$HNC_TEST_DIR/untouched")" = do-not-touch ] && \
    [ ! -L "$upr_home/data/runtime_version" ] && test_pass || test_fail "redirected version metadata write"

test_start "rollback: legacy snapshot still restores when new executable is broken"
upr_seed
upr_pack
printf '%s\n' '#!/bin/sh' 'exit 127' > "$upr_home/daemon/hnc_httpd/hnc_httpd"
chmod 755 "$upr_home/daemon/hnc_httpd/hnc_httpd"
upr_fault; upr_rc=$?
[ "$upr_rc" = 9 ] && [ "$(cat "$upr_home/bin/hnc_watchdog")" = old-bin ] && \
    [ "$(cat "$upr_home/daemon/hnc_httpd/hnc_httpd")" = old-httpd ] && \
    grep -q '"state":"old"' "$upr_home/data/rules.json" && test_pass || test_fail "legacy fallback broken"
