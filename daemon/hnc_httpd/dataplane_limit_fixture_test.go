package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 保留真实脚本、JSON 与命令回执路径，仅替换设备发现、TC 和 iptables，禁止宿主网络操作。
func installLimitScriptFixture(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HNC_TEST_MODE", "1")
	t.Setenv("HNC_JSON", filepath.Join(dir, "bin", "hnc_json"))
	t.Setenv("MODDIR", dir)
	script := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "bin", name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	netRoot := filepath.Join(dir, "run", "net", "wlan2")
	if err := os.MkdirAll(netRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(netRoot, "ifindex"), []byte("5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"apply_device_rule.sh", "tc_restore_plan.sh", "tc_ownership.sh", "json_set.sh", "json_set_batch.sh", "hnc_json", "json_guard.sh", "hnc_lock.sh", "hnc_constants.sh", "hnc_env.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "hnc_env.sh" {
			// runBin 只导出允许的系统变量。在夹具里绑定临时接口，生产执行环境保持不变。
			b = append([]byte(`export HNC_SYS_NET="$HNC_DIR/run/net" HNC_SKIP_PATH_HARDENING=1 PATH="$HNC_DIR/bin:$PATH"
`), b...)
		}
		script(name, string(b))
	}
	script("ip", "#!"+testShellBin()+"\nexit 1\n")
	script("device_detect.sh", "echo wlan2\n")
	script("iptables_manager.sh", `echo "iptables: $*" >> "$HNC_DIR/run/script.trace"
if [ "$1" = unmark ];then exit "$(cat "$HNC_DIR/run/HNC_MOCK_UNMARK_RC" 2>/dev/null || echo 0)";fi
exit 0
`)
	script("tc_manager.sh", `echo "tc: $*" >> "$HNC_DIR/run/script.trace"
if [ "$1" = repair_limit ]; then
    # 这里只模拟 TC 返回协议。用真实恢复计划验证槽位、读取旧值，绝不将
    # 仅返回 0 的空输出或被拒绝的恢复当作已确认的成功。
    slot="$HNC_DIR/run/tc_limit_repair_$3"
    [ "$(cat "$slot")" = "$4 $3" ] || exit 14
    plan=$(sh "$HNC_DIR/bin/tc_restore_plan.sh" "$2" --repairs) || exit 14
    row=$(printf '%s\n' "$plan" | awk -v m="$4" -v id="$3" '$1=="repair" && $2==m && $3==id {print}')
    iface=$2
    set -- $row
    [ "$#" = 10 ] || exit 14
    sh "$0" set_limit "$iface" "$3" "$5" "$6" "$4" >/dev/null || exit 14
    rm -f "$slot" || exit 14
    echo LIMIT_ROLLBACK=verified
    exit 0
fi
echo LIMIT_VERIFY=verified
if [ "$1" = set_limit ] && [ "$4/$5" = "10/2" ];then exit "$(cat "$HNC_DIR/run/HNC_MOCK_RESTORE_RC" 2>/dev/null || echo 0)";fi
exit "$(cat "$HNC_DIR/run/HNC_MOCK_TC_RC" 2>/dev/null || echo 0)"
`)
	if err := os.WriteFile(filepath.Join(dir, "run", "native_dp.disabled"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
}
