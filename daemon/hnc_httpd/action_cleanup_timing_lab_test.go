//go:build linux && hnc_timing_lab

package main

import (
	"strings"
	"testing"
	"time"
)

// go test -tags hnc_timing_lab -count=1 -run '^TestOfflineTiming620$' .
// 真计时和真实 HTTP 处理、单写者。仅在临时目录延迟脚本，网络命令沿用隔离替身。
func TestOfflineTiming620(t *testing.T) {
	f := newCleanupFixture(t)
	f.write("data/rules.json", strings.Replace(f.read("data/rules.json"), `"devices":{`, `"devices":{"`+cleanD+`":{"mark_id":9,"down_mbps":5},`, 1))
	f.write("bin/cleanup_offline_devices.sh", `#!/system/bin/sh
# HNC-OFFLINE-V1
echo "$3" >> "$HNC_DIR/entered"
case "$3" in
  `+cleanC+`) sleep 21 ;;
  `+cleanD+`) sleep 11 ;;
esac
exec sh "$HNC_DIR/bin/cleanup_stale_rules.sh" "$@"
`)
	rev, _ := f.get()
	start := time.Now()
	res := f.post(rev, strings.Join([]string{cleanC, cleanD, cleanE}, ","), "1")
	elapsed := time.Since(start)
	seen := f.read("entered")
	t.Logf("耗时 %v，实际启动 %q，回执 %+v", elapsed, seen, res)
	if elapsed < 32*time.Second || elapsed >= 60*time.Second || seen != cleanC+"\n"+cleanD+"\n" ||
		res.OK || actionHTTPStatus(res) != 500 || res.Status != actionStatusPartial ||
		!strings.Contains(res.Detail, "已核实撤销 2 条") || !strings.Contains(res.Detail, "剩余时间") {
		t.Fatal("应核实前两台，在时间不足时保留第三台")
	}
	next, _ := f.get()
	saved, valid := readOfflineRules(f.dir)
	if !valid || rev == next || saved.keys[cleanC] != "" || saved.keys[cleanD] != "" || saved.keys[cleanE] != cleanE {
		t.Fatal("配置与部分完成回执不符", saved.keys)
	}
	if stale := f.post(rev, cleanE, "1"); stale.OK || actionHTTPStatus(stale) != 409 || f.read("entered") != seen {
		t.Fatal("旧确认值不可继续", stale)
	}
	if done := f.verified(f.post(next, cleanE, "1")); done.RulesRemoved != 1 || f.read("entered") != seen+cleanE+"\n" {
		t.Fatal("重新确认后应只撤销剩余设备", done)
	}
}
