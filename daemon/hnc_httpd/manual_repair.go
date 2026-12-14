package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func wantsDPRepair(p map[string]string) bool {
	return dpParamTruthy(p["resync"]) || dpParamTruthy(p["repair"])
}

// 即使守护脚本退出码为 0，也可能报告探测失败、硬件仍在旁路，或无法恢复系统设置。
// 这里只确认本轮政策与观测结果，不代表已在客户端测得吞吐。
func guardRepairIssue(out, iface string, index int, start time.Time) string {
	m := flatProbeFields(strings.TrimSpace(out))
	integer := func(k string) int64 {
		n, _ := m[k].(json.Number)
		i, _ := n.Int64()
		return i
	}
	if m == nil || m["iface"] != iface || integer("ifindex") != int64(index) ||
		integer("last_check") < start.Unix() || integer("last_check") > time.Now().Unix()+1 {
		return "offload: 本轮保护状态或接口未核实"
	}
	reason, _ := m["reason_code"].(string)
	if reason != "ok" {
		return fmt.Sprintf("offload: 保护未完全就绪 (%.64s)", reason)
	}
	if m["mode"] == "off" && m["offload_state"] == "SKIPPED" {
		return ""
	}
	if (m["mode"] == "auto" || m["mode"] == "on") && m["sample_available"] == true {
		switch m["offload_state"] {
		case "IDLE", "CAPABLE":
			return ""
		case "ACTIVE":
			return "offload: 仍检测到硬件转发，限速效果待核实"
		}
	}
	return "offload: 缺少有效观测，限速效果待核实"
}

func repairCurrentDataplane(s *server, override string) actionResp {
	dir := s.hncDir
	iface := readHotspotIfaceName(dir)
	if iface == "" {
		return actionResp{Error: "restore unavailable", Detail: "no active hotspot interface"}
	}
	if v := strings.TrimSpace(override); v != "" && v != iface {
		return actionResp{Error: "bad params", Detail: "热点接口已改变，请刷新后重试"}
	}
	idx, err := resolveIfaceIndexForRestore(iface)
	if err != nil || idx <= 0 {
		return actionResp{Error: "restore unavailable", Detail: "无法确认当前热点接口"}
	}
	current := func() bool {
		if iface != readHotspotIfaceName(dir) {
			return false
		}
		n, err := resolveIfaceIndexForRestore(iface)
		return err == nil && n == idx
	}
	var problems []string
	fail := func(problem string) actionResp {
		problems = append(problems, problem)
		if err := markLimitRepair(dir); err != nil {
			problems = append(problems, "无法安排重试: "+err.Error())
		}
		return actionResp{Error: "restore failed", Status: actionStatusFailed, Detail: strings.Join(problems, " / ")}
	}
	start := time.Now()
	guardRC, guardOut := runBin(dir, "hnc_offload_guard.sh", "apply", iface)
	if guardRC != 0 {
		problems = append(problems, fmt.Sprintf("offload rc=%d: %.240s", guardRC, strings.TrimSpace(guardOut)))
	} else if issue := guardRepairIssue(guardOut, iface, idx, start); issue != "" {
		problems = append(problems, issue)
	}
	if !current() {
		return fail("保护检查期间接口已改变，未重放队列")
	}
	rc, detail := runBin(dir, "tc_manager.sh", "restore", iface)
	InvalidateDataplaneReconcileNative(dir, "")
	if rc != 0 && rc != 8 {
		return fail(fmt.Sprintf("tc restore rc=%d: %.240s", rc, strings.TrimSpace(detail)))
	}
	if !current() {
		return fail("队列恢复期间接口已改变，需重新同步")
	}
	if rc == 0 && lastLine(detail) != fmt.Sprintf("RESTORE_VERIFY=verified iface=%s ifindex=%d", iface, idx) {
		return fail("tc restore: 缺少匹配当前接口的完成回执")
	}
	// rc=8 可能已恢复静态根类。仍要重放动态仲裁结果，但整体不能报完整成功。
	if rc == 8 {
		if _, capacity, _ := shapingRestorePartial(dir); capacity {
			problems = append(problems, "tc restore rc=8: 活跃 IPv6 地址数超过上限，规则只能部分覆盖")
		} else {
			problems = append(problems, fmt.Sprintf("tc restore rc=8: %.240s", strings.TrimSpace(detail)))
		}
	}
	fin := finishRestoreNow(s, iface, idx, true)
	// 静态规则返回部分生效并不改变护航只支持下行的事实。仅真正的收尾失败需要重试。
	if fin.onlyExpressDownstream() && current() {
		problems = append(problems, fin.Detail)
	} else if !fin.OK || fin.IfindexChanged || !current() {
		if !fin.OK {
			problems = append(problems, fin.Detail)
		} else {
			problems = append(problems, "收尾期间接口已改变，需重新同步")
		}
		if err := markLimitRepair(dir); err != nil {
			problems = append(problems, "无法安排重试: "+err.Error())
		}
	}
	if len(problems) > 0 {
		return actionResp{Error: "restore partial", Status: actionStatusPartial, Detail: strings.Join(problems, " / "), Steps: map[string]string{"finalize": fin.Status}}
	}
	return actionResp{OK: true, Status: fin.Status}
}
