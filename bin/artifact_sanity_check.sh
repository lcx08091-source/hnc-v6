#!/system/bin/sh
# HNC flashable artifact sanity checker (v6.1+)
# Detect GitHub Actions outer ZIP wrappers and stale hnc_httpd binaries before install.

set +e
ZIP="$1"
FAIL=0
WARN=0
TMPBASE="${TMPDIR:-/tmp}"
[ -d "$TMPBASE" ] || TMPBASE="."
TMPDIR_CHECK=$(mktemp -d "$TMPBASE/hnc_artifact_check.XXXXXX") || exit 1
TMP="$TMPDIR_CHECK/check"
say(){ printf '%s\n' "$*"; }
ok(){ say "[OK] $*"; }
warn(){ WARN=$((WARN+1)); say "[WARN] $*"; }
fail(){ FAIL=$((FAIL+1)); say "[FAIL] $*"; }
cleanup(){ rm -rf "$TMPDIR_CHECK" 2>/dev/null; }
trap cleanup EXIT INT TERM
usage(){ cat <<'EOF_USAGE'
Usage: sh bin/artifact_sanity_check.sh <HNC-module.zip>
Checks direct flashability, nested ZIPs, required files, hnc_httpd/hnc_dpid ELF arch, embedded versions and v5.3 SQM/DPI symbols.
EOF_USAGE
}
[ -z "$ZIP" ] || [ "$ZIP" = "-h" ] || [ "$ZIP" = "--help" ] && { usage; [ -z "$ZIP" ] && exit 2 || exit 0; }
[ -f "$ZIP" ] || { fail "artifact not found: $ZIP"; say "summary: failures=$FAIL warnings=$WARN"; exit 1; }
command -v unzip >/dev/null 2>&1 || { fail "unzip not found; cannot inspect artifact"; say "summary: failures=$FAIL warnings=$WARN"; exit 1; }

_ASC_DIR=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." 2>/dev/null && pwd -P)
_ASC_VER=$(awk -F= '$1=="version"{print $2; exit}' "$_ASC_DIR/module.prop" 2>/dev/null | tr -d '\r')
say "HNC artifact sanity check ${_ASC_VER:-v6.1}"
say "artifact=$ZIP"
unzip -t "$ZIP" >"$TMP.unzip_test" 2>&1
[ $? -eq 0 ] && ok "zip integrity OK" || { fail "zip integrity failed"; cat "$TMP.unzip_test"; }
unzip -l "$ZIP" > "$TMP.list" 2>/dev/null
awk 'NR>3 && $0 !~ /---------/ {print $4}' "$TMP.list" | sed '/^$/d' > "$TMP.entries"
TOTAL_ENTRIES=$(wc -l < "$TMP.entries" 2>/dev/null | tr -d ' ')
awk 'NR>3 && $1 == "0" {print $4}' "$TMP.list" > "$TMP.empty"
ROOT_MODULE=$(grep -Fx 'module.prop' "$TMP.entries" | head -1)
if ! awk 'NF && seen[$0]++ { exit 1 }' "$TMP.entries"; then fail "duplicate ZIP entry"; fi
ANY_MODULE=$(grep -E '(^|/)module\.prop$' "$TMP.entries" | head -1)
NESTED_ZIPS=$(grep -E '\.zip$' "$TMP.entries" | sed '/^$/d')
NESTED_COUNT=$(printf '%s\n' "$NESTED_ZIPS" | sed '/^$/d' | wc -l | tr -d ' ')

# CI 的目标与包内标记是两条独立证据。手动检查时也必须有唯一、有效的标记。
PACKAGE_ABI=$(unzip -p "$ZIP" bin/hnc_pkg_abi 2>/dev/null | awk '
  NR == 1 { value=$0 }
  END { if (NR == 1) print value }
')
EXPECT_ABI="${HNC_EXPECT_ABI:-$PACKAGE_ABI}"
[ "$PACKAGE_ABI" = "$EXPECT_ABI" ] || fail "ABI marker mismatch: package=$PACKAGE_ABI expected=$EXPECT_ABI"
case "$EXPECT_ABI" in
  arm64-v8a)   WANT_MACHINE="b7 00" ;;
  armeabi-v7a) WANT_MACHINE="28 00" ;;
  *) fail "unknown or missing ABI: $EXPECT_ABI"; WANT_MACHINE="?" ;;
esac
say "expected ABI=$EXPECT_ABI"

if [ -n "$ROOT_MODULE" ]; then
  ok "module.prop is at ZIP root; package is directly flashable"
else
  fail "module.prop is not at ZIP root; do not flash this ZIP directly"
  if [ "$TOTAL_ENTRIES" = "1" ] && [ "$NESTED_COUNT" = "1" ]; then
    fail "this looks like a GitHub Actions outer wrapper containing an inner module ZIP: $NESTED_ZIPS"
  elif [ -n "$ANY_MODULE" ]; then
    fail "module.prop exists only under a subdirectory: $ANY_MODULE"
  else
    fail "module.prop missing from artifact"
  fi
fi
[ "$NESTED_COUNT" -gt 0 ] && fail "artifact contains nested ZIP(s); use the inner module ZIP or fix packaging: $(printf '%s' "$NESTED_ZIPS" | tr '\n' ' ')" || ok "artifact has no nested ZIP"
grep -E '\.rej$|\.orig$' "$TMP.entries" >/dev/null && fail "artifact contains .rej/.orig patch residue" || ok "artifact has no .rej/.orig residue"
grep -E '(^|/)[^/]+\.TODO$' "$TMP.entries" >/dev/null && fail "artifact contains .TODO unfinished file" || ok "artifact has no .TODO unfinished file"
grep -E '(^|/)(\.ssh|id_rsa|id_ed25519|.*_ed25519|.*_rsa|.*\.pem)$' "$TMP.entries" >/dev/null && fail "artifact may contain private key/secret files" || ok "artifact has no obvious private key/secret files"
grep -E '(^|/)fake_api\.js$|^tools(/|$)' "$TMP.entries" >/dev/null && fail "artifact contains dev/mock files (fake_api.js or tools/)" || ok "artifact has no dev/mock files (fake_api.js or tools/)"
for req in LICENSE update.json update-dev.json action.sh service.sh post-fs-data.sh uninstall.sh META-INF/com/google/android/update-binary META-INF/com/google/android/updater-script webroot/index.html webroot/changelog.html webroot/hyalite.js webroot/LICENSE-hyalite webroot/css/base.css webroot/css/components.css webroot/css/diagnostics.css webroot/css/dashboard.css webroot/css/navigation.css webroot/css/liquid.css webroot/css/frosted.css webroot/css/precision.css webroot/css/cyber.css webroot/css/alpha2.css webroot/css/focus.css webroot/css/focus-devices.css webroot/css/focus-data.css webroot/css/focus-utility.css webroot/css/contact.css webroot/js/core.js webroot/js/fx.js webroot/js/optics.js webroot/js/devices.js webroot/js/observations.js webroot/js/apps.js webroot/js/stats.js webroot/js/settings.js webroot/js/settings_panel.js webroot/js/sheets.js webroot/js/vector_v6.js webroot/js/radio.js webroot/js/liquid.js webroot/js/frosted.js webroot/js/precision.js webroot/js/cyber.js webroot/js/focus.js webroot/js/main.js data/dpi_rules.d/96-system-updates-v6.json webroot/json-health.html bin/hnc_env.sh bin/hnc_json bin/hnc_compat.sh bin/hnc_iface.sh bin/hotspot_autostart.sh bin/hotspot_schedule.sh bin/hnc_hotspot_nat.sh bin/capability_probe.sh daemon/hnc_httpd/hnc_httpd bin/hnc_dpid bin/hnc_watchdog bin/hnc_launcher bin/fork_probe bin/hotspotd bin/hnc_ipc bin/mdns_resolve bin/dpi_rules_import.sh data/dpi_rules.d/00-core-meta.json data/ip_owner.bin data/pkg_app_map.json bin/hnc_clsact_ctl bin/hnc_tc_ingress bin/hnc_clsact.o bin/hnc_applabel.dex bin/hnc_clsact_sync.sh bin/hnc_offload_guard.sh bin/hnc_mtk_hwnat.sh bin/hnc_control.sh bin/hnc_update_channel.sh bin/hnc_tc_tuning.sh bin/hnc_lock.sh bin/self_firewall_sync.sh bin/debug_bundle.sh bin/tc_manager.sh bin/tc_ownership.sh bin/hnc_capability_read.sh bin/tc_vector.sh bin/tc_restore_plan.sh bin/json_guard.sh bin/app_tree_ownership.sh bin/app_limits_targets.sh bin/hnc_iptables_lifecycle.sh bin/hnc_xt_timeout.sh bin/hnc_filter_verify.sh bin/hnc_clock.sh bin/hnc_rule_seen.sh bin/cleanup_stale_rules.sh bin/cleanup_offline_devices.sh bin/cleanup.sh bin/hnc_rollback.sh bin/watchdog.sh bin/hnc_runtime_sync.sh bin/hnc_proc.sh customize.sh bin/hnc_arch.sh; do
  if ! grep -Fx "$req" "$TMP.entries" >/dev/null; then
    fail "required file missing at ZIP root path: $req"
  elif grep -Fx "$req" "$TMP.empty" >/dev/null; then
    fail "required file empty: $req"
  else
    ok "required file exists: $req"
  fi
done

# 在临时目录按目标 ABI 选择覆盖层，只运行源码树的函数，不执行包内脚本。
_check_runtime() (
  _tree="$TMP.runtime.$1"
  unzip -qo "$ZIP" module.prop 'bin/*' 'webroot/*' daemon/hnc_httpd/hnc_httpd -d "$_tree" || exit 1
  _links=$(find "$_tree" -type l -print) && [ -z "$_links" ] || exit 1
  [ -f "$_tree/bin/hnc_manifest.sh" ] && [ -s "$_tree/bin/hnc_manifest.sh" ] || exit 1
  . "$_ASC_DIR/bin/hnc_arch.sh" && . "$_ASC_DIR/bin/hnc_manifest.sh" &&
    HNC_ABI_OVERRIDE="$1" HNC_ABILIST_OVERRIDE="$1" hnc_arch_select "$_tree" >/dev/null &&
    hnc_manifest_verify "$_tree"
)
# 旧包没有清单。新安装器即使丢了清单和校验脚本也要报错。
if grep -Eq '^bin/((arm64-v8a|armeabi-v7a)/)?hnc_runtime[.]manifest$|^bin/hnc_manifest[.]sh$' "$TMP.entries" ||
   unzip -p "$ZIP" customize.sh 2>/dev/null | grep -qF hnc_manifest_verify; then
  for target in arm64-v8a armeabi-v7a; do
    [ "$target" = "$EXPECT_ABI" ] || grep -q "^bin/$target/" "$TMP.entries" || continue
    _check_runtime "$target" && ok "bin/hnc_runtime.manifest matches $target" ||
      fail "bin/hnc_runtime.manifest missing or runtime verification failed for $target"
  done
fi

if unzip -p "$ZIP" bin/hnc_applabel.dex 2>/dev/null | LC_ALL=C grep -a -qF "io/hnc/applabel/UsbTether;"; then ok "USB helper in DEX"; else fail "missing USB helper in DEX"; fi
if unzip -p "$ZIP" bin/hnc_applabel.dex 2>/dev/null | LC_ALL=C grep -a -qF "io/hnc/applabel/RadioSurvey;"; then ok "radio survey helper in DEX"; else fail "missing radio survey helper in DEX"; fi
if unzip -p "$ZIP" bin/hnc_applabel.dex 2>/dev/null | LC_ALL=C grep -a -qF "io/hnc/applabel/RadioPolicy;"; then ok "radio policy helper in DEX"; else fail "missing radio policy helper in DEX"; fi
if unzip -p "$ZIP" bin/hnc_applabel.dex 2>/dev/null | LC_ALL=C grep -a -qF "io/hnc/applabel/RadioCards;"; then ok "per-SIM radio helper in DEX"; else fail "missing per-SIM radio helper in DEX"; fi
if unzip -p "$ZIP" bin/hnc_applabel.dex 2>/dev/null | LC_ALL=C grep -a -qF "io/hnc/applabel/RadioRanges;"; then ok "selection range helper in DEX"; else fail "missing selection range helper in DEX"; fi
# 每个字段恰好一行，防止管理器和检查器选中不同的值。
_prop_value() {
  awk -F= -v key="$1" '$1 == key { n++; value=substr($0,length(key)+2) }
    END { if (n != 1 || value == "") exit 1; print value }' "$2"
}
VER=""; VC=""
if [ -n "$ROOT_MODULE" ]; then
  unzip -p "$ZIP" module.prop > "$TMP.module.prop" 2>/dev/null
  ID=$(_prop_value id "$TMP.module.prop") && [ "$ID" = hotspot_net_ctl ] || fail "wrong or duplicate module.prop id"
  VER=$(_prop_value version "$TMP.module.prop") && [ "$VER" = "$_ASC_VER" ] || fail "wrong or duplicate module.prop version"
  VC=$(_prop_value versionCode "$TMP.module.prop") &&
    [ "$VC" = "$(_prop_value versionCode "$_ASC_DIR/module.prop")" ] || fail "wrong or duplicate module.prop versionCode"
  if [ "$EXPECT_ABI" = arm64-v8a ]; then
    _url=$(_prop_value updateJson "$TMP.module.prop") &&
      [ "$_url" = "https://raw.githubusercontent.com/lcx08091-source/hnc-v6/main/update.json" ] ||
      fail "arm64-v8a updateJson must use the stable subscription"
  elif grep -q '^updateJson=' "$TMP.module.prop"; then
    fail "armeabi-v7a must omit updateJson"
  fi
  # 成品保留两份离线清单。预发布期稳定通道仍然指向正式版，不用候选码覆盖它。
  for _feed in update.json update-dev.json; do
    unzip -p "$ZIP" "$_feed" > "$TMP.$_feed" 2>/dev/null &&
      cmp -s "$TMP.$_feed" "$_ASC_DIR/$_feed" || fail "$_feed differs from source"
  done
  say "module.prop version=$VER versionCode=$VC"
  [ -n "$VER" ] && ok "module.prop version is present" || fail "module.prop version missing"
  echo "$VC" | grep -Eq '^[0-9]+$' && ok "module.prop versionCode is numeric" || fail "module.prop versionCode is not numeric"
fi

# v5.3.0-rc20.0: hnc_dpid must be packaged. rc17 accidentally omitted it,
# which made fresh installs lose the DPI observer even though the WebUI/API existed.
if grep -x 'bin/hnc_dpid' "$TMP.entries" >/dev/null; then
  mkdir -p "$TMP.extract" 2>/dev/null
  unzip -p "$ZIP" bin/hnc_dpid > "$TMP.extract/hnc_dpid" 2>/dev/null
  if [ -s "$TMP.extract/hnc_dpid" ]; then
    ok "hnc_dpid binary can be extracted"
    if command -v grep >/dev/null 2>&1; then
      if grep -a -E '0\.5\.|hnc_dpid' "$TMP.extract/hnc_dpid" >/dev/null 2>&1; then
        ok "hnc_dpid contains expected version/name marker"
      else
        fail "hnc_dpid missing expected version/name marker; binary may be stale or wrong"
      fi
    else
      warn "grep not available; skipped hnc_dpid version/name marker check"
    fi
  else
    fail "hnc_dpid extraction failed or produced empty file"
  fi
fi

if grep -x 'daemon/hnc_httpd/hnc_httpd' "$TMP.entries" >/dev/null; then
  mkdir -p "$TMP.extract" 2>/dev/null
  unzip -p "$ZIP" daemon/hnc_httpd/hnc_httpd > "$TMP.extract/hnc_httpd" 2>/dev/null
  if [ -s "$TMP.extract/hnc_httpd" ]; then
    ok "hnc_httpd binary can be extracted"
    if command -v grep >/dev/null 2>&1; then
      [ -n "$VER" ] && { grep -a -F "$VER" "$TMP.extract/hnc_httpd" >/dev/null 2>&1 && ok "hnc_httpd embeds module version $VER" || fail "hnc_httpd does not embed module version $VER; Go binary may be stale"; }
      case "$VER" in
        v6.*)
          [ -n "$VC" ] && grep -a -F "$VC" "$TMP.extract/hnc_httpd" >/dev/null 2>&1 ||
            fail "hnc_httpd does not embed module versionCode $VC"
          for v6sym in /api/vector_sync /api/leakguard/events /api/v6/express /api/v6/blackbox /api/backup; do
            grep -a -F "$v6sym" "$TMP.extract/hnc_httpd" >/dev/null 2>&1 && ok "hnc_httpd embeds $v6sym" || fail "hnc_httpd missing $v6sym"
          done ;;
      esac
    else warn "grep not available; skipped hnc_httpd version/API symbol checks"; fi
  else fail "hnc_httpd extraction failed or produced empty file"; fi
fi
# v5.22: 全部原生二进制 ABI 一致性(混架构是多 ABI
# 打包最可能出的错: 某个构建步骤忘了传 arch, arm64 产物混进 armv7 包)。
# (customize.sh / bin/hnc_arch.sh 已并入上方 required file 清单)
_elf_machine() {
  # 核验魔数、位数、小端和 e_machine，不能把两个相同偏移的字节当作 ELF。
  unzip -p "$ZIP" "$1" 2>/dev/null | head -c 20 > "$TMP.elfhdr" 2>/dev/null
  od -An -tx1 -N20 "$TMP.elfhdr" 2>/dev/null | awk '
    { for (i=1;i<=NF;i++) b[++n]=$i }
    END {
      if (n != 20 || b[1] b[2] b[3] b[4] != "7f454c46" || b[6] != "01" || b[7] != "01") exit 1
      if ((b[19] == "b7" && b[5] == "02") || (b[19] == "28" && b[5] == "01") ||
          (b[19] == "f7" && b[5] == "02" && b[17] == "01" && b[18] == "00")) print b[19] " " b[20]
    }
  '
}
_elf_check_16k() { # <zip-entry> — Android 15/16 16KB page size gate (PT_LOAD p_align >= 0x4000)
  command -v readelf >/dev/null 2>&1 || return 0
  mkdir -p "$TMP.extract" 2>/dev/null
  _e16_f="$TMP.extract/elf16k.$$"
  unzip -p "$ZIP" "$1" > "$_e16_f" 2>/dev/null
  [ -s "$_e16_f" ] || { rm -f "$_e16_f" 2>/dev/null; return 0; }
  _e16_out=$(readelf -l -W "$_e16_f" 2>/dev/null)
  [ -n "$_e16_out" ] || _e16_out=$(readelf -l "$_e16_f" 2>/dev/null)
  rm -f "$_e16_f" 2>/dev/null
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
      if (al < 16384 || (al % 16384) != 0) {
        if (bad == "") bad = $NF
      }
      next
    }
    $1 == "LOAD" { pend = 1; next }
    pend && $NF ~ /^0[xX][0-9a-fA-F]+$/ {
      pend = 0
      loads++
      al = hex2num($NF)
      if (al < 16384 || (al % 16384) != 0) {
        if (bad == "") bad = $NF
      }
    }
    END {
      if (loads == 0) print "SKIP"
      else if (bad != "") print "FAIL:" bad
      else print "OK"
    }
  ')
  case "$_e16_res" in
    OK) ok "16KB PT_LOAD alignment (0x4000+): $1" ;;
    FAIL:*) fail "arm64-v8a ELF PT_LOAD underaligned (< 0x4000 / 16KB): $1 align=${_e16_res#FAIL:}" ;;
    *) ;;
  esac
}
if command -v od >/dev/null 2>&1; then
  # 两套 ARM 包共用一个小端 ELF64 可重定位 BPF 对象，不能混入主机或 Android 二进制。
  [ "$(_elf_machine bin/hnc_clsact.o)" = "f7 00" ] || fail "wrong ELF target: bin/hnc_clsact.o"
  for b in bin/hotspotd bin/hnc_ipc bin/mdns_resolve bin/hnc_tc_ingress bin/hnc_clsact_ctl \
           bin/hnc_launcher bin/fork_probe bin/hnc_dpid bin/hnc_watchdog \
           daemon/hnc_httpd/hnc_httpd; do
    grep -Fx "$b" "$TMP.entries" >/dev/null || continue
    M=$(_elf_machine "$b")
    if [ "$M" = "$WANT_MACHINE" ]; then
      ok "ABI $EXPECT_ABI: $b"
      [ "$EXPECT_ABI" = "arm64-v8a" ] && _elf_check_16k "$b"
    else
      fail "ABI mismatch: $b machine='$M' (want $WANT_MACHINE for $EXPECT_ABI)"
    fi
  done
  # 可选的通用包覆盖层 bin/<abi>/*: 每层内二进制必须与该层 ABI 一致
  for ov in arm64-v8a armeabi-v7a; do
    case "$ov" in arm64-v8a) OW="b7 00" ;; *) OW="28 00" ;; esac
    for b in $(grep -E "^bin/$ov/[^/]+$" "$TMP.entries"); do
      [ "$b" != "bin/$ov/hnc_runtime.manifest" ] || continue
      M=$(_elf_machine "$b")
      if [ "$M" = "$OW" ]; then
        ok "overlay ABI $ov: $b"
        [ "$ov" = "arm64-v8a" ] && _elf_check_16k "$b"
      else
        fail "overlay ABI mismatch: $b machine='$M' (want $OW)"
      fi
    done
  done
else
  fail "od not available; cannot verify ELF ABI"
fi

say "summary: failures=$FAIL warnings=$WARN"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
