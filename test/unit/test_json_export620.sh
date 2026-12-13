#!/system/bin/sh
# sh ./test/run_all.sh unit/test_json_export620
# 仅复制两个入口到合成目录。把默认下载路径也替换掉，使旧版回归测试不触达公共文件。
diag_fixture() {
  cd "$HNC_TEST_DIR" || exit 1
  HNC="$PWD/fixture"
  HNC_DIR="$HNC"
  MODDIR="$HNC"
  HNC_TEST_MODE=1
  FAKE_DL="$PWD/downloads"
  HNC_JSON_DIAG_OUT="$FAKE_DL"
  collector="$HNC/bin/json_diag_bundle.sh"
  web="$HNC/bin/json_export_for_web.sh"
  last="$HNC/run/json_diag_last.txt"
  export HNC HNC_DIR MODDIR HNC_TEST_MODE FAKE_DL HNC_JSON_DIAG_OUT
  mkdir -p "$HNC/bin" "$HNC/run" "$HNC/logs" "$HNC/data" "$FAKE_DL"
  for script in json_diag_bundle.sh json_export_for_web.sh; do
    # BusyBox 的独立 ash 可绕过 PATH 中的替身，用同名函数仅替换这三个外部依赖。
    cat > "$HNC/bin/$script" <<'MOCK'
date() { echo 20260101-123456; }
tar() {
  case "$DIAG_FAULT" in
    error) echo NEVER-EXPORT >&2; return 13 ;;
    empty) return 0 ;;
    corrupt) echo junk; return 0 ;;
    interrupted) sh -c 'kill -TERM "$$"'; return 1 ;;
  esac
  command tar "$@"
}
mv() {
  if [ "$DIAG_FAULT" = collision ] && [ "$1" = -n ]; then
    printf 'foreign\n' > "$3"
    printf '%s\n' "$3" > "$HNC/collision"
  fi
  command mv "$@"
}
MOCK
    sed 's|/sdcard/Download|${FAKE_DL}|g; s|/system/bin/tar|${FAKE_DL}/no-tar|g' \
        "$HNC_REPO_ROOT/bin/$script" >> "$HNC/bin/$script"
    chmod +x "$HNC/bin/$script"
  done
  printf '%s\n' '{"hotspot_pass":"NEVER-EXPORT"}' > "$HNC/data/rules.json"
  printf '%s\n' '{"token":"NEVER-EXPORT"}' > "$HNC/data/remote_tokens.json"
  printf '%s\n' 'error secret=NEVER-EXPORT' > "$HNC/logs/errors.log"
  ln -s "$HNC/data/remote_tokens.json" "$HNC/run/tc_state.json"
  old="$FAKE_DL/hnc-json-debug-20260101-123456.tar.gz"
  printf 'original\n' > "$old"
  printf '%s\n' "$old" > "$last"
}

diag_clean() {
  for p in "$HNC"/.json-diag.* "$HNC"/run/.json-export.* "$FAKE_DL"/.hnc-json-debug-*; do
    [ ! -e "$p" ] && [ ! -L "$p" ] || exit 1
  done
  [ "$(cat "$old")" = original ]
}

diag_failure() {
  rc=0
  sh "$web" > reply 2> err || rc=$?
  [ "$rc" -ne 0 ] && [ ! -s err ] || exit 1
  grep -q '"ok":false' reply
  grep -q "\"rc\":$rc," reply
  grep -q '"path":""' reply
  if grep -Eq 'NEVER-EXPORT|original' reply; then exit 1; fi
  [ "$(cat "$last")" = "$old" ]
  diag_clean
}

test_start "JSON 诊断包打包异常、写入失败与冲突保留上一份记录"
(
  set -e
  diag_fixture
  export DIAG_FAULT
  for DIAG_FAULT in error empty corrupt interrupted collision; do
    diag_failure
  done
  [ "$(cat "$(cat "$HNC/collision")")" = foreign ]
  DIAG_FAULT=
  HNC_JSON_DIAG_OUT="$old/bad-dir"
  diag_failure
  ln -s "$FAKE_DL" "$PWD/alias"
  HNC_JSON_DIAG_OUT="$PWD/alias/"
  diag_failure
  HNC_JSON_DIAG_OUT="$FAKE_DL"
  # 即使工具返回成功和历史路径，也不能把旧文件当作当前结果。
  printf '%s\n' '# HNC-JSON-DIAG-V1' 'cat "$HNC/run/json_diag_last.txt"' > "$collector"
  diag_failure
)
if [ "$?" = 0 ]; then test_pass; else test_fail "异常归档虚报、覆盖或残留"; fi

test_start "JSON 诊断包两次同秒导出独立回执，归档不包含敏感样本"
(
  set -e
  diag_fixture
  unset HNC_JSON_DIAG_OUT
  sh "$web" > a & first=$!
  sh "$web" > b & second=$!
  result=0
  wait "$first" || result=1
  wait "$second" || result=1
  [ "$result" = 0 ]
  for response in a b; do
    grep -q '"ok":true,"rc":0' "$response"
    path="$(sed -n 's/.*"path":"\([^"]*\)".*/\1/p' "$response")"
    case "$path" in "$FAKE_DL"/hnc-json-debug-20260101-123456-*.tar.gz) ;; *) exit 1 ;; esac
    base="${path##*/}"
    prefix="${base%.tar.gz}"
    tar -tzf "$path" > entries
    grep -Fxq "$prefix/manifest.json" entries
    if grep -Eq 'remote_tokens.json|tc_state.json' entries; then exit 1; fi
    tar -xOzf "$path" "$prefix/live_json/rules.json" "$prefix/log_tail/errors.log.tail.txt" > samples
    grep -q '<redacted>' samples
    if grep -q NEVER-EXPORT samples; then exit 1; fi
    printf '%s\n' "$path" > "$response.path"
  done
  [ "$(cat a.path)" != "$(cat b.path)" ]
  grep -Fxq "$(cat "$last")" a.path b.path
  diag_clean
)
if [ "$?" = 0 ]; then test_pass; else test_fail "混用并发结果或未脱敏"; fi

test_start "JSON 诊断包保留 CLI 成功回执，Web 使用指定目录并转义特殊字符"
(
  set -e
  diag_fixture
  HNC_JSON_DIAG_OUT='-custom path "x"\q'
  sh "$collector" > cli
  [ "$(head -n 1 cli)" = 'HNC JSON debug bundle created:' ]
  cli_path="$(sed -n '2s/^  //p' cli)"
  [ -s "$cli_path" ]
  sh "$web" > reply
  path="$(cat "$last")"
  case "$path" in "$PWD/$HNC_JSON_DIAG_OUT"/hnc-json-debug-*.tar.gz) ;; *) exit 1 ;; esac
  [ "$path" != "$cli_path" ] && [ -s "$path" ] || exit 1
  grep -Fq -- '-custom path \"x\"\\q/' reply
  grep -Fq "${path##*/}" reply
  diag_clean
)
if [ "$?" = 0 ]; then test_pass; else test_fail "CLI 或自定义目录不兼容"; fi
