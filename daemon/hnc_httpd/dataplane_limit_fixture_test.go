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
	for _, name := range []string{"apply_device_rule.sh", "tc_restore_plan.sh", "json_set.sh", "json_set_batch.sh", "hnc_json", "json_guard.sh", "hnc_lock.sh", "hnc_constants.sh", "hnc_env.sh"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		script(name, string(b))
	}
	script("device_detect.sh", "echo wlan2\n")
	script("iptables_manager.sh", `echo "iptables: $*" >> "$HNC_DIR/run/script.trace"
if [ "$1" = unmark ];then exit "$(cat "$HNC_DIR/run/HNC_MOCK_UNMARK_RC" 2>/dev/null || echo 0)";fi
exit 0
`)
	script("tc_manager.sh", `echo "tc: $*" >> "$HNC_DIR/run/script.trace"
echo LIMIT_VERIFY=verified
if [ "$1" = set_limit ] && [ "$4/$5" = "10/2" ];then exit "$(cat "$HNC_DIR/run/HNC_MOCK_RESTORE_RC" 2>/dev/null || echo 0)";fi
exit "$(cat "$HNC_DIR/run/HNC_MOCK_TC_RC" 2>/dev/null || echo 0)"
`)
	if err := os.WriteFile(filepath.Join(dir, "run", "native_dp.disabled"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
}
