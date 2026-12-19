#!/system/bin/sh
# HNC preflight checker (v6.1+ SemVer alpha/beta/rc & byte-hygiene aware)
# Runs in Termux/Android shell or GitHub Actions bash/sh.
# Usage:
#   sh bin/ci_preflight.sh                 # source tree checks
#   sh bin/ci_preflight.sh --artifact ZIP  # also inspect built module ZIP/artifact ZIP

set +e
ROOT="$(pwd)"
ARTIFACT=""
FAIL=0
WARN=0

say(){ printf '%s\n' "$*"; }
ok(){ say "[OK] $*"; }
warn(){ WARN=$((WARN+1)); say "[WARN] $*"; }
fail(){ FAIL=$((FAIL+1)); say "[FAIL] $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --artifact) shift; ARTIFACT="$1" ;;
    --artifact=*) ARTIFACT="${1#--artifact=}" ;;
  esac
  shift
done

_PF_VER="$(awk -F= '$1=="version"{print $2; exit}' module.prop 2>/dev/null | tr -d '\r')"
say "HNC preflight ${_PF_VER:-v6.1}"
say "root=$ROOT"

# 1. Patch residue check
# rc30.12.30 (P2.12): 扩展黑名单. 之前 zip 里曾经混进过 .bak.<timestamp> 文件
# (bin/version_consistency_check.sh.bak.1777517057 等), 占模块 zip 体积也让安装包
# 看着不专业. 现在 release zip / source tree 一律不允许这些临时文件.
RESIDUE="$(find . -path './.git' -prune -o \( \
    -name '*.rej' -o -name '*.orig' \
    -o -name '*.bak' -o -name '*.bak.[0-9]*' -o -name '*~' \
    -o -name '*.TODO' -o -name '.DS_Store' -o -name 'Thumbs.db' \
  \) -print 2>/dev/null | head -n 50)"
if [ -n "$RESIDUE" ]; then
  fail "patch/editor residue found (.rej/.orig/.bak/~/.TODO/.DS_Store/Thumbs.db):"
  say "$RESIDUE"
else
  ok "no patch/editor residue (.rej/.orig/.bak/~/.TODO/.DS_Store)"
fi
ROOT_TODO="$(find . -maxdepth 1 -name '*.TODO' -print 2>/dev/null)"
if [ -n "$ROOT_TODO" ]; then
  fail "unfinished root .TODO file(s) must be resolved before release: $ROOT_TODO"
else
  ok "no root .TODO draft files"
fi
if [ -s LICENSE ]; then
  ok "formal LICENSE file present and non-empty"
else
  fail "formal LICENSE file missing or empty at repo root"
fi

# 2. Secrets / accidental home repo files
SECRET_HITS="$(find . -path './.git' -prune -o \( -path './.ssh/*' -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*_ed25519' -o -name '*_rsa' -o -name '*.pem' \) -print 2>/dev/null | head -n 50)"
if [ -n "$SECRET_HITS" ]; then
  fail "possible private key / .ssh files in repo:"
  say "$SECRET_HITS"
else
  ok "no obvious private keys/.ssh files"
fi

# 3. module.prop sanity
if [ ! -f module.prop ]; then
  fail "module.prop missing"
else
  VER="$(awk -F= '$1=="version"{print $2; exit}' module.prop)"
  VC="$(awk -F= '$1=="versionCode"{print $2; exit}' module.prop)"
  say "module.prop version=$VER versionCode=$VC"
  # v5.9.0: 正则与 bin/version_consistency_check.sh 统一为同一表达式。
  # 此前这里强制 -rc[0-9]+(连正式版 v5.8.8 都判 unexpected)且只认 -hf,
  # 那边只认 -hotfix —— 两个护栏互相矛盾等于没有护栏。不匹配升级为 fail。
  if command -v od >/dev/null 2>&1; then
    MP_BOM="$(head -c 3 module.prop | od -An -tx1 2>/dev/null | tr -d ' \t\r\n')"
    [ "$MP_BOM" = "efbbbf" ] && fail "module.prop contains UTF-8 BOM (breaks Magisk/KSU grep_prop)" || ok "module.prop has no UTF-8 BOM"
  fi
  if grep -q "$(printf '\r')" module.prop 2>/dev/null; then
    fail "module.prop contains CRLF carriage returns"
  else
    ok "module.prop uses clean UNIX LF line endings"
  fi
  if echo "$VER" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.?[0-9]+(\.[0-9]+){0,3})?(-(hotfix|hf)[0-9]+(\.[0-9]+)?)?$'; then
    ok "module.prop version format looks valid"
  else
    fail "module.prop version format is unexpected: $VER"
  fi
  if echo "$VC" | grep -Eq '^[0-9]+$'; then
    ok "module.prop versionCode is numeric"
  else
    fail "module.prop versionCode is not numeric"
  fi
fi

# 4. Required files
for f in webroot/index.html webroot/hyalite.js webroot/LICENSE-hyalite webroot/css/base.css webroot/css/components.css webroot/css/diagnostics.css webroot/css/dashboard.css webroot/css/navigation.css webroot/css/liquid.css webroot/css/frosted.css webroot/css/precision.css webroot/css/cyber.css webroot/css/alpha2.css webroot/css/focus.css webroot/css/focus-devices.css webroot/css/focus-data.css webroot/css/focus-utility.css webroot/css/contact.css webroot/js/core.js webroot/js/fx.js webroot/js/optics.js webroot/js/devices.js webroot/js/observations.js webroot/js/apps.js webroot/js/stats.js webroot/js/settings.js webroot/js/settings_panel.js webroot/js/sheets.js webroot/js/vector_v6.js webroot/js/radio.js webroot/js/liquid.js webroot/js/frosted.js webroot/js/precision.js webroot/js/cyber.js webroot/js/focus.js webroot/js/main.js data/dpi_rules.d/96-system-updates-v6.json webroot/json-health.html bin/hnc_env.sh bin/hnc_clsact_sync.sh bin/hnc_offload_guard.sh bin/hnc_mtk_hwnat.sh bin/hnc_control.sh bin/hnc_update_channel.sh bin/hnc_tc_tuning.sh bin/hnc_lock.sh bin/self_firewall_sync.sh bin/debug_bundle.sh bin/json_guard.sh bin/json_set.sh bin/json_doctor.sh bin/json_diag_bundle.sh bin/stats_diag.sh bin/stats_identity_diag.sh bin/stats_retention_diag.sh bin/stats_health_summary.sh bin/hnc_dpid bin/dpi_rules_import.sh data/dpi_rules.d/00-core-meta.json; do
  if [ -e "$f" ]; then ok "required file exists: $f"; else warn "required file missing: $f"; fi
done
# v5.22: 安装期 ABI 选择(customize.sh → bin/hnc_arch.sh)缺一不可 —— 缺了 armv7
# 设备会装上 arm64 二进制(或反之)且毫无提示。
for f in customize.sh bin/hnc_arch.sh; do
  if [ -f "$f" ]; then ok "required file exists: $f"; else fail "required file missing: $f (install-time ABI selection)"; fi
done

# 5. Executable bits & POSIX sh -n syntax gate, source tree check only.
for f in customize.sh service.sh post-fs-data.sh uninstall.sh action.sh bin/hnc_env.sh bin/iptables_manager.sh bin/apply_app_limits.sh bin/apply_app_qos.sh bin/connblock_sync.sh bin/cleanup.sh bin/v6_sync.sh bin/self_firewall_sync.sh bin/json_set.sh bin/json_set_batch.sh bin/json_guard.sh bin/json_doctor.sh bin/json_diag_bundle.sh bin/stats_diag.sh bin/stats_identity_diag.sh bin/stats_retention_diag.sh bin/stats_health_summary.sh bin/tc_manager.sh bin/watchdog.sh bin/hnc_dpid bin/dpi_rules_import.sh bin/hnc_clsact_ctl bin/hnc_clsact_sync.sh bin/hnc_offload_guard.sh bin/hnc_mtk_hwnat.sh bin/hnc_control.sh bin/hnc_update_channel.sh bin/hnc_tc_tuning.sh bin/hnc_lock.sh bin/debug_bundle.sh daemon/hnc_httpd/build.sh; do
  [ -e "$f" ] || continue
  if [ -x "$f" ]; then ok "executable: $f"; else fail "not executable: $f"; fi
done

SH_SYNTAX_BAD=0
for sf in customize.sh post-fs-data.sh service.sh uninstall.sh action.sh bin/*.sh; do
  [ -f "$sf" ] || continue
  if ! sh -n "$sf" >/dev/null 2>&1; then
    fail "sh -n syntax check failed: $sf"
    SH_SYNTAX_BAD=$((SH_SYNTAX_BAD + 1))
  fi
done
[ "$SH_SYNTAX_BAD" -eq 0 ] && ok "all lifecycle & bin/*.sh scripts pass sh -n" 

# 6. hnc_httpd binary/source sanity
if [ -f daemon/hnc_httpd/hnc_httpd ]; then
  if [ -x daemon/hnc_httpd/hnc_httpd ]; then ok "hnc_httpd binary exists and executable"; else fail "hnc_httpd binary exists but is not executable"; fi
else
  warn "daemon/hnc_httpd/hnc_httpd not present in source tree; CI must build it before packaging"
fi


# 6a. hnc_dpid binary sanity. DPI WebUI/API is useless on fresh installs if
# the real observer binary is missing from the package/source tree.
if [ -f bin/hnc_dpid ]; then
  if [ -x bin/hnc_dpid ]; then ok "hnc_dpid binary exists and executable"; else fail "hnc_dpid binary exists but is not executable"; fi
  if [ -s bin/hnc_dpid ]; then ok "hnc_dpid binary is non-empty"; else fail "hnc_dpid binary is empty"; fi
  if command -v od >/dev/null 2>&1; then
    DPID_MACHINE="$(od -An -tx1 -j18 -N2 bin/hnc_dpid 2>/dev/null | awk '{print $1 " " $2}')"
    case "$DPID_MACHINE" in
      "b7 00") ok "hnc_dpid is AArch64 ELF: $DPID_MACHINE" ;;
      "28 00") warn "hnc_dpid is 32-bit ARM ELF: $DPID_MACHINE; expected arm64 package?" ;;
      *) fail "bin/hnc_dpid is not Android ARM/AArch64 ELF: machine='$DPID_MACHINE'" ;;
    esac
  else
    warn "od unavailable; cannot inspect bin/hnc_dpid architecture"
  fi
  if command -v strings >/dev/null 2>&1; then
    DPID_MARKERS="$({ strings -a bin/hnc_dpid 2>/dev/null || strings bin/hnc_dpid 2>/dev/null; } | grep -E '0\.5\.|hnc_dpid' | head -n 5)"
    if [ -n "$DPID_MARKERS" ]; then ok "hnc_dpid contains expected version/name marker"; else fail "hnc_dpid missing expected version/name marker"; fi
  else
    warn "strings unavailable; cannot inspect hnc_dpid version/name marker"
  fi
else
  # v5.9.0: fail → warn。bin/hnc_dpid 自 PKG-1 起从 git 移除、由 CI 构建期
  # 产出,而本脚本在构建之前跑 —— 干净源码树上 fail 是常态误报,正是
  # build.yml 里 continue-on-error 存在的原因。降为 warn 后 build.yml 才能
  # 摘掉 continue-on-error 让真 fail 拦住构建。(artifact 模式对成品 zip 的
  # 同名检查保持 fail 不动 —— 成品必须有。)
  warn "bin/hnc_dpid not present in source tree; CI must build it before packaging"
fi

# 6a1. Android 15/16 16KB page-size gate: any arm64-v8a ELF present in source tree must have PT_LOAD p_align >= 0x4000.
_elf_check_16k_file() {
  command -v readelf >/dev/null 2>&1 || return 0
  _e16_f="$1"
  [ -s "$_e16_f" ] || return 0
  _e16_out=$(readelf -l -W "$_e16_f" 2>/dev/null)
  [ -n "$_e16_out" ] || _e16_out=$(readelf -l "$_e16_f" 2>/dev/null)
  _e16_res=$(printf '%s\n' "$_e16_out" | awk '
    function hex2num(h,    i, c, v, res) {
      sub(/^0[xX]/, "", h)
      if (h == "") return -1
      res = 0
      for (i = 1; i <= length(h); i++) {
        c = tolower(substr(h, i, 1))
        v = index("0123456789abcdef", c) - 1
        if (v < 0) return -1
        res = res * 16 + v
      }
      return res
    }
    $1 == "LOAD" && $NF ~ /^0[xX][0-9a-fA-F]+$/ {
      loads++
      al = hex2num($NF)
      if (al < 16384 || (al % 16384) != 0) { if (bad == "") bad = $NF }
      next
    }
    $1 == "LOAD" { pend = 1; next }
    pend && $NF ~ /^0[xX][0-9a-fA-F]+$/ {
      pend = 0
      loads++
      al = hex2num($NF)
      if (al < 16384 || (al % 16384) != 0) { if (bad == "") bad = $NF }
    }
    END {
      if (loads == 0) print "SKIP"
      else if (bad != "") print "FAIL:" bad
      else print "OK"
    }
  ')
  case "$_e16_res" in
    OK) ok "16KB PT_LOAD alignment (0x4000+): $_e16_f" ;;
    FAIL:*) fail "arm64-v8a ELF PT_LOAD underaligned (< 0x4000 / 16KB): $_e16_f align=${_e16_res#FAIL:}" ;;
    *) ;;
  esac
}
if command -v od >/dev/null 2>&1 && command -v readelf >/dev/null 2>&1; then
  for _ef in daemon/hnc_httpd/hnc_httpd bin/hnc_dpid bin/hotspotd bin/hnc_ipc bin/mdns_resolve \
             bin/hnc_tc_ingress bin/hnc_clsact_ctl bin/hnc_launcher bin/fork_probe bin/hnc_watchdog \
             bin/arm64-v8a/*; do
    [ -f "$_ef" ] || continue
    _em="$(od -An -tx1 -j18 -N2 "$_ef" 2>/dev/null | awk '{print $1 " " $2}')"
    [ "$_em" = "b7 00" ] && _elf_check_16k_file "$_ef"
  done
fi

# 6a2. v5.22: armeabi-v7a 构建暂存目录(CI 构建期产物, 打 armv7 包用)里的
# 二进制必须全是 32 位 ARM ELF —— 防止某个构建步骤忘了传 arch 把 arm64 混进去。
if [ -d bin/armeabi-v7a ]; then
  if command -v od >/dev/null 2>&1; then
    for f in bin/armeabi-v7a/*; do
      [ -f "$f" ] || continue
      M="$(od -An -tx1 -j18 -N2 "$f" 2>/dev/null | awk '{print $1 " " $2}')"
      if [ "$M" = "28 00" ]; then ok "armv7 staging is ARM ELF: $f"; else fail "armv7 staging binary is not 32-bit ARM ELF: $f machine='$M'"; fi
    done
  else
    warn "od unavailable; cannot inspect bin/armeabi-v7a architecture"
  fi
fi

# 6b. (v5.26 T8 删除) hnc_json_c 可选助手检查 —— C 版 JSON 工具从未上线,
# 源码与打包路径均已移除, 无需再查 ELF 架构。

# 7. Version drift warning: detect very old hotfix strings in live web/go files.
OLD_HITS="$(grep -RnE 'hotfix4|hotfix10|hotfix16\.7|hotfix17\.3' webroot daemon/hnc_httpd 2>/dev/null | head -n 30)"
if [ -n "$OLD_HITS" ]; then
  warn "old hotfix strings found; verify they are changelog-only, not runtime version:"
  say "$OLD_HITS"
else
  ok "no obvious stale runtime hotfix strings"
fi

# 8. Optional JSON regression test
if [ -x bin/json_regression_test.sh ]; then
  say "running bin/json_regression_test.sh"
  sh bin/json_regression_test.sh
  RC=$?
  if [ "$RC" = "0" ]; then ok "json regression test passed"; else fail "json regression test failed rc=$RC"; fi
else
  warn "bin/json_regression_test.sh missing/skipped"
fi

# 8b. json-health 页面的统计诊断卡片接线检查
# (v5.2 shadow / RC 灰度 helper 已随统计迁移收尾移除, 这里只查活的 stats_health_summary)
if [ -f webroot/json-health.html ]; then
  if grep -q 'health_summary_raw' webroot/json-health.html; then
    ok "json-health page exposes stats health summary"
  else
    fail "json-health page missing stats health summary card"
  fi
else
  fail "webroot/json-health.html missing"
fi
if [ -x bin/stats_health_summary.sh ]; then
  ok "stats health summary helper exists"
else
  fail "bin/stats_health_summary.sh missing or not executable"
fi
# 9. Artifact ZIP checks, if supplied.
if [ -n "$ARTIFACT" ]; then
  if [ ! -f "$ARTIFACT" ]; then
    fail "artifact not found: $ARTIFACT"
  elif ! command -v unzip >/dev/null 2>&1; then
    warn "unzip not available; artifact checks skipped"
  else
    say "checking artifact=$ARTIFACT"
    TMPBASE="${TMPDIR:-$ROOT/.tmp}"
    mkdir -p "$TMPBASE" 2>/dev/null || TMPBASE="$ROOT"
    ZIPTMP="$TMPBASE/hnc_zip_test.$$"
    CHECK_ARTIFACT="$ARTIFACT"

    # v5.3.0-rc5: accept GitHub Actions outer wrapper downloads for inspection,
    # but always validate the actual inner flashable module ZIP. This avoids the
    # false workflow where the outer artifact passes upload but users accidentally
    # try to flash it.
    if [ -f bin/artifact_pick_flashable.sh ]; then
      PICK_DIR="$TMPBASE/hnc_flashable_pick.$$"
      PICK_OUT="$TMPBASE/hnc_flashable_pick.$$.log"
      sh bin/artifact_pick_flashable.sh "$ARTIFACT" "$PICK_DIR" > "$PICK_OUT" 2>&1
      PICK_RC=$?
      cat "$PICK_OUT"
      PICKED="$(awk -F= '$1=="flashable_artifact"{print $2}' "$PICK_OUT" | tail -n 1)"
      if [ "$PICK_RC" = "0" ] && [ -n "$PICKED" ] && [ -f "$PICKED" ]; then
        CHECK_ARTIFACT="$PICKED"
        [ "$CHECK_ARTIFACT" = "$ARTIFACT" ] && ok "artifact is directly flashable" || warn "using extracted inner flashable artifact for checks: $CHECK_ARTIFACT"
      else
        fail "artifact flashable picker failed rc=$PICK_RC"
      fi
    else
      warn "bin/artifact_pick_flashable.sh missing; wrapper auto-detection skipped"
    fi

    unzip -t "$CHECK_ARTIFACT" >"$ZIPTMP" 2>&1
    if [ $? -eq 0 ]; then ok "artifact zip integrity OK"; else fail "artifact zip integrity failed"; cat "$ZIPTMP"; fi
    LIST="$(unzip -l "$CHECK_ARTIFACT" 2>/dev/null)"
    echo "$LIST" | grep -E '\.rej|\.orig' >/dev/null && fail "artifact contains .rej/.orig" || ok "artifact has no .rej/.orig"
    echo "$LIST" | grep -E '(^|/)(\.ssh|id_rsa|id_ed25519|.*_ed25519|.*_rsa|.*\.pem)' >/dev/null && fail "artifact may contain secrets" || ok "artifact has no obvious secrets"
    echo "$LIST" | grep -E 'daemon/hnc_httpd/hnc_httpd$' >/dev/null && ok "artifact contains hnc_httpd" || fail "artifact missing daemon/hnc_httpd/hnc_httpd"
    echo "$LIST" | grep -E 'bin/hnc_dpid$' >/dev/null && ok "artifact contains hnc_dpid" || fail "artifact missing bin/hnc_dpid"
    echo "$LIST" | grep -E 'webroot/index.html$' >/dev/null && ok "artifact contains webroot/index.html" || fail "artifact missing webroot/index.html"
    echo "$LIST" | grep -E 'webroot/json-health.html$' >/dev/null && ok "artifact contains json-health.html" || warn "artifact missing json-health.html"

    # hotfix20.9: artifact-level version checks. This catches the common mistake
    # where CI builds an old module.prop.
    MOD_ENTRY="$(echo "$LIST" | awk '{print $4}' | grep -E '(^|/)module\.prop$' | head -n 1)"
    if [ -n "$MOD_ENTRY" ]; then
      unzip -p "$CHECK_ARTIFACT" "$MOD_ENTRY" > "$ZIPTMP.module.prop" 2>/dev/null
      ZIP_VER="$(awk -F= '$1=="version"{print $2; exit}' "$ZIPTMP.module.prop" 2>/dev/null)"
      ZIP_VC="$(awk -F= '$1=="versionCode"{print $2; exit}' "$ZIPTMP.module.prop" 2>/dev/null)"
      SRC_VER="$(awk -F= '$1=="version"{print $2; exit}' module.prop 2>/dev/null)"
      SRC_VC="$(awk -F= '$1=="versionCode"{print $2; exit}' module.prop 2>/dev/null)"
      say "artifact module.prop version=$ZIP_VER versionCode=$ZIP_VC"
      [ -n "$ZIP_VER" ] && [ "$ZIP_VER" = "$SRC_VER" ] && ok "artifact version matches source" || fail "artifact version mismatch: source=$SRC_VER artifact=$ZIP_VER"
      [ -n "$ZIP_VC" ] && [ "$ZIP_VC" = "$SRC_VC" ] && ok "artifact versionCode matches source" || fail "artifact versionCode mismatch: source=$SRC_VC artifact=$ZIP_VC"
    else
      fail "artifact missing module.prop"
    fi

    DPID_ENTRY="$(echo "$LIST" | awk '{print $4}' | grep -E '(^|/)bin/hnc_dpid$' | head -n 1)"
    if [ -n "$DPID_ENTRY" ]; then
      unzip -p "$CHECK_ARTIFACT" "$DPID_ENTRY" > "$ZIPTMP.hnc_dpid" 2>/dev/null
      if [ -s "$ZIPTMP.hnc_dpid" ]; then
        ok "artifact hnc_dpid can be extracted"
        if command -v od >/dev/null 2>&1; then
          DM="$(od -An -tx1 -j18 -N2 "$ZIPTMP.hnc_dpid" 2>/dev/null | awk '{print $1 " " $2}')"
          # v5.22: HNC_EXPECT_ABI=armeabi-v7a 时 32 位 ARM 才是正确的
          case "${HNC_EXPECT_ABI:-arm64-v8a}:$DM" in
            "armeabi-v7a:28 00") ok "artifact hnc_dpid is 32-bit ARM ELF (armv7 package): $DM" ;;
            "armeabi-v7a:"*) fail "artifact hnc_dpid is not 32-bit ARM ELF in armv7 package: $DM" ;;
            *":b7 00") ok "artifact hnc_dpid is AArch64 ELF: $DM" ;;
            *":28 00") warn "artifact hnc_dpid is 32-bit ARM ELF: $DM; expected arm64 package?" ;;
            *) fail "artifact hnc_dpid is not Android ARM/AArch64 ELF: machine='$DM'" ;;
          esac
        else
          warn "od unavailable; cannot inspect artifact hnc_dpid architecture"
        fi
        if command -v strings >/dev/null 2>&1; then
          DPID_ART_MARKERS="$({ strings -a "$ZIPTMP.hnc_dpid" 2>/dev/null || strings "$ZIPTMP.hnc_dpid" 2>/dev/null; } | grep -E '0\.5\.|hnc_dpid' | head -n 5)"
          if [ -n "$DPID_ART_MARKERS" ]; then ok "artifact hnc_dpid contains expected version/name marker"; else fail "artifact hnc_dpid missing expected version/name marker"; fi
        fi
      else
        fail "artifact hnc_dpid present but extraction failed or produced empty file"
      fi
    else
      fail "artifact missing bin/hnc_dpid"
    fi

    # v5.26 T8: C 版 JSON 工具已删, 包里不该再出现它(防旧构建产物被误打进去)。
    if echo "$LIST" | awk '{print $4}' | grep -qE '(^|/)bin/hnc_json_c$'; then
      fail "artifact contains bin/hnc_json_c (removed in v5.26; stale build output?)"
    else
      ok "artifact has no hnc_json_c helper (removed in v5.26)"
    fi

    echo "$LIST" | awk '{print $4}' | grep -E '\.zip$' >/dev/null && warn "artifact contains nested zip; verify this is not an Actions outer wrapper" || ok "artifact has no nested zip"

    # v5.3.0-rc5: strict sanity runs on CHECK_ARTIFACT, which is either the
    # original direct module ZIP or the extracted inner module ZIP.
    if [ -x bin/artifact_sanity_check.sh ]; then
      say "running bin/artifact_sanity_check.sh on $CHECK_ARTIFACT"
      sh bin/artifact_sanity_check.sh "$CHECK_ARTIFACT"
      RC=$?
      if [ "$RC" = "0" ]; then ok "artifact sanity check passed"; else fail "artifact sanity check failed rc=$RC"; fi
    else
      warn "bin/artifact_sanity_check.sh missing; strict artifact sanity gate skipped"
    fi

    rm -rf "$PICK_DIR" 2>/dev/null || true
    rm -f "$ZIPTMP" "$ZIPTMP.module.prop" "$ZIPTMP.hnc_dpid" "$PICK_OUT" 2>/dev/null || true
  fi
fi

# rc30.12.33 (P0.1) — 防止 src/hnc_httpd/ 副本复发
# 历史: rc30.12.32 时仓库里同时存在 src/hnc_httpd/ 和 daemon/hnc_httpd/, README 声称
# 完全一致, 实际分叉 120+ 行. rc30.12.33 删 src/hnc_httpd/, daemon/ 是唯一源. 加这个
# check 是为了防止以后有人(或 AI 协作者)"为了对称性"又把源码复制回 src/.
if [ -d "src/hnc_httpd" ]; then
    # 允许保留极少数 marker 文件(.gitkeep / README.md 等文档), 但不能有 .go 源码
    GO_FILES_IN_SRC=$(find src/hnc_httpd -maxdepth 2 -type f -name '*.go' 2>/dev/null | wc -l)
    if [ "$GO_FILES_IN_SRC" -gt 0 ]; then
        echo "[ERROR] src/hnc_httpd/ contains $GO_FILES_IN_SRC .go file(s) — double source tree forbidden since rc30.12.33"
        echo "        唯一权威源在 daemon/hnc_httpd/, src/hnc_httpd/ 不应再包含 .go 源码"
        echo "        修复方式: git rm src/hnc_httpd/*.go (以及 go.mod/go.sum/web/ 等构建产物)"
        find src/hnc_httpd -maxdepth 2 -type f -name '*.go' | head -n 10 | sed 's/^/        /'
        FAIL=$((FAIL+1))
    else
        ok "src/hnc_httpd/ 不含 .go 源码 (P0.1 唯一源码树检查)"
    fi
else
    ok "src/hnc_httpd/ 不存在 (P0.1 唯一源码树检查)"
fi

# 10. v5.28 A4: pitfall lint(老坑规则: 时区 / toybox grep / ps 判活 / 告警
# 写入 / json_escape Tab)。存量白名单见 bin/pitfall_lint.allow, 只拦新增。
if [ -f "bin/pitfall_lint.sh" ]; then
    _pl_tmpbase="${TMPDIR:-/tmp}"
    [ -d "$_pl_tmpbase" ] && [ -w "$_pl_tmpbase" ] || _pl_tmpbase="/data/local/tmp"
    [ -d "$_pl_tmpbase" ] && [ -w "$_pl_tmpbase" ] || _pl_tmpbase="$ROOT"
    _pl_out="$_pl_tmpbase/.pitfall_lint.$$"
    trap 'rm -f "$_pl_out" 2>/dev/null' INT TERM
    sh bin/pitfall_lint.sh "$ROOT" > "$_pl_out" 2>&1
    _pl_rc=$?
    if [ "$_pl_rc" -eq 0 ]; then
        ok "pitfall lint: 0 新增违规"
    elif [ "$_pl_rc" -eq 1 ]; then
        fail "pitfall lint 发现新增违规(规则见 bin/pitfall_lint.sh 文件头):"
        sed 's/^/        /' "$_pl_out"
    else
        # rc=2: 环境 / 用法错误(例如 artifact 测试搭的精简仓库没有 service.sh), 不是违规
        warn "pitfall lint 无法运行(rc=$_pl_rc): $(head -n 1 "$_pl_out" 2>/dev/null)"
    fi
    rm -f "$_pl_out" 2>/dev/null || true
    trap - INT TERM
else
    warn "bin/pitfall_lint.sh 不存在, 跳过 pitfall lint"
fi

if [ -e ".extract" ]; then
    fail "residue directory/file .extract found in repo root"
else
    ok "no .extract residue directory"
fi

# 11. Zero-Emoji Hygiene Gate (production code, tests, docs & CHANGELOG.md)
_PY_BIN=""
if command -v python3 >/dev/null 2>&1; then
    _PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    _PY_BIN="python"
fi
if [ -n "$_PY_BIN" ]; then
    _EMOJI_HITS=$("$_PY_BIN" - "$ROOT" <<'PYEOF'
import os, sys

root = sys.argv[1]
bmp_emoji = {
    0x231A, 0x231B, 0x23E9, 0x23EA, 0x23EB, 0x23EC, 0x23ED, 0x23EE, 0x23EF,
    0x23F0, 0x23F1, 0x23F2, 0x23F3, 0x23F8, 0x23F9, 0x23FA,
    0x2614, 0x2615, 0x2648, 0x2649, 0x264A, 0x264B, 0x264C, 0x264D, 0x264E,
    0x264F, 0x2650, 0x2651, 0x2652, 0x2653, 0x267F, 0x2693, 0x26A0, 0x26A1,
    0x26AA, 0x26AB, 0x26BD, 0x26BE, 0x26C4, 0x26C5, 0x26CE, 0x26D4, 0x26EA,
    0x26F2, 0x26F3, 0x26F5, 0x26FA, 0x26FD, 0x2705, 0x2708, 0x2709, 0x270A,
    0x270B, 0x270C, 0x270D, 0x2728, 0x274C, 0x274E, 0x2753, 0x2754, 0x2755,
    0x2757, 0x2763, 0x2764, 0x2795, 0x2796, 0x2797, 0x27B0, 0x27BF,
    0x2B1B, 0x2B1C, 0x2B50, 0x2B55, 0xFE0F, 0x200D, 0x20E3,
}

def is_emoji(ch):
    cp = ord(ch)
    return (0x1F000 <= cp <= 0x1FAFF) or (cp in bmp_emoji)

skip_dirs = {'.git', '.tmp', 'node_modules'}
skip_exts = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.woff', '.woff2', '.ttf', '.o', '.so', '.a', '.zip', '.gz', '.xz', '.tar'}
found = []

for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip_dirs]
    for fn in sorted(filenames):
        _, ext = os.path.splitext(fn)
        if ext.lower() in skip_exts:
            continue
        fp = os.path.join(dirpath, fn)
        rel = os.path.relpath(fp, root)
        try:
            with open(fp, 'rb') as bf:
                if bf.read(4).startswith(b'\x7fELF'):
                    continue
            with open(fp, 'r', encoding='utf-8') as f:
                for lineno, line in enumerate(f, 1):
                    bad = [f'U+{ord(c):04X}' for c in line if is_emoji(c)]
                    if bad:
                        found.append(f'{rel}:{lineno}: {",".join(sorted(set(bad)))}')
                        if len(found) >= 30:
                            break
        except (UnicodeDecodeError, OSError):
            continue
        if len(found) >= 30:
            break
    if len(found) >= 30:
        break

if found:
    print('\n'.join(found))
PYEOF
    )
    if [ -n "$_EMOJI_HITS" ]; then
        fail "Emoji codepoints found in repository (zero-emoji policy):"
        printf '%s\n' "$_EMOJI_HITS" | sed 's/^/        /'
    else
        ok "zero emoji codepoints across production code, docs & CHANGELOG.md"
    fi
else
    warn "python3/python unavailable; skipping Unicode emoji codepoint scan"
fi

say "summary: failures=$FAIL warnings=$WARN"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
