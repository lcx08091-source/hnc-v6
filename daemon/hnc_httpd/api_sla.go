// api_sla.go — v5.7.0-rc42 · 只读 SLA / 运行健康聚合端点。
//
// 把散落在 run/ 下的真实计数器 + 标记聚合成一个 /api/sla,供设置页"运行健康"
// 面板展示,从"修 bug 驱动"转向"数据驱动维护"。
//
// 诚实原则(同 /api/metrics 的 instrumented:false 思路):没有埋点的信号一律返回
// null / 省略,绝不编造数字。计数器来源:
//   dpid.start_count            (dpid main 启动 +1, 持久, lifetime 重启数)
//   watchdog_full_restore.count (watchdog full_restore +1, 持久)
//   dpid.crashflag              (近 60 秒的保护记录，含当前启动预记，不等于真实崩溃次数)
//   tc_repair_fail_count        (watchdog tc 修复连续失败数, 熔断器)
//   uplink_fail_count           (上行 IFB/police 失败累计)
//   tc_qos_fallback / uplink_unsupported (能力降级标记, 存在=降级中)

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/runfs"
)

func (s *server) apiSLA(w http.ResponseWriter, r *http.Request) {
	run := filepath.Join(s.hncDir, "run")

	now := time.Now()
	readInt := func(name string) any {
		b, err := runfs.ReadRegular(filepath.Join(run, name), 128)
		if err != nil {
			return nil
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil || n < 0 {
			return nil
		}
		return n
	}
	recentProtection := func() any {
		b, err := runfs.ReadRegular(filepath.Join(run, "dpid.crashflag"), runfs.CrashMaxBytes)
		if err != nil {
			return nil
		}
		marks, valid := runfs.RecentCrashMarks(b, now)
		if !valid {
			return nil
		}
		return len(marks)
	}
	marker := func(name string) any {
		st, err := os.Lstat(filepath.Join(run, name))
		if os.IsNotExist(err) {
			return false
		}
		if err != nil || !runfs.ValidRegular(st) {
			return nil
		}
		return true
	}

	resp := map[string]interface{}{
		"generated_at": now.Unix(),
		// 重启 / 崩溃
		"dpid_restart_count":          readInt("dpid.start_count"),
		"dpid_crash_recent":           recentProtection(),
		"watchdog_full_restore_count": readInt("watchdog_full_restore.count"),
		// tc / 上行健康
		"tc_repair_fail_count": readInt("tc_repair_fail_count"),
		"uplink_fail_count":    readInt("uplink_fail_count"),
		// 能力降级标记(存在=正处于降级)
		"qos_fallback_active": marker("tc_qos_fallback"),
		"uplink_unsupported":  marker("uplink_unsupported"),
	}
	setNoStore(w)
	writeJSON(w, http.StatusOK, resp)
}
