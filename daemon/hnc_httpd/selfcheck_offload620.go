package main

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// 真机复用与 DPI 相同的启动标识、暂停标记、接口代次和样本时效校验。
// 模拟文件系统没有文件时间，接口索引和启动标识均由注入的环境提供。
func scOffloadSnapshot(c *scCtx, now time.Time) (map[string]any, bool) {
	var g map[string]any
	var iface string
	var down bool
	index := offloadIfindex
	if c.isReal() {
		iface, down = offloadBinding(c.env.HNCDir)
		g = readOffloadGuard(c.env.HNCDir)
	} else {
		g = c.readJSON(offloadGuardPath(c.env.HNCDir))
		if g == nil {
			return nil, false
		}
		state := c.readTrim(c.hnc("run", "hnc_state"))
		down = state == "PENDING"
		if name, active := strings.CutPrefix(state, "ACTIVE:"); active && isValidHotspotIfaceName(name) {
			iface = name
		}
		boot := asString(g["boot_id"])
		delete(g, "boot_id")
		g["generation_current"] = len(boot) == 36 && boot == c.readTrim("/proc/sys/kernel/random/boot_id") && !c.env.Exists(c.hnc("data", "hnc.paused"))
		index = func(name string) int {
			v, _ := strconv.Atoi(c.readTrim("/sys/class/net/" + name + "/ifindex"))
			return v
		}
	}
	checked, ok := evidenceInteger(g["last_check"])
	return g, (iface != "" || down) && g["generation_current"] == true && ok && now.Before(time.Unix(checked, 0).Add(offloadSampleTTL)) &&
		offloadFreshAtIndex(g, iface, down, offloadSampleTTL, now, index)
}

// 联发科开关可在守护下次检查前先被恢复。两份记录冲突时不能沿用旧的关闭回执。
func scHwnatConfirmed(g, hw map[string]any, now time.Time) bool {
	ts, ok := evidenceInteger(hw["ts"])
	checked, valid := evidenceInteger(g["last_check"])
	return ok && valid && ts <= checked && now.Before(time.Unix(ts, 0).Add(offloadSampleTTL)) &&
		hw["detected"] == true && hw["action"] == asString(g["hwnat"]) && hw["reason_code"] == "ok"
}

// 只向厂商诊断传递本代守护记录和可用的流量状态。守护介入与实际限速效果分开报告。
func scOffloadGuardItem(c *scCtx, hw map[string]any) (scItem, map[string]any, string) {
	it := scItem{ID: "offload_guard", Label: "offload 兜底", Status: scInfo, Value: "当前状态待核实"}
	now := c.env.Now()
	g, current := scOffloadSnapshot(c, now)
	if g == nil {
		it.Detail = "未读取到有效的守护记录"
		// 仅沿用缺少守护文件时的一次独立采样，不能用它证明守护已介入。
		script := c.hnc("bin", "check_offload.sh")
		if !c.env.Exists(offloadGuardPath(c.env.HNCDir)) && !c.env.Exists(c.hnc("data", "hnc.paused")) && c.env.Exists(script) {
			ctx, cancel := context.WithTimeout(c.ctx, 9*time.Second)
			out, err := c.env.Run(ctx, "sh", script)
			cancel()
			if state := strings.TrimSpace(lastLine(out)); err == nil && (state == "ACTIVE" || state == "IDLE" || state == "CAPABLE" || state == "NOMAP") {
				it.Detail += "。独立探测返回 " + state
			}
		}
		return it, nil, ""
	}
	mode := asString(g["mode"])
	knownMode := mode == "auto" || mode == "on" || mode == "off"
	if knownMode {
		it.Value = "记录模式 " + mode + " · " + it.Value
	}
	reason := asString(g["reason_code"])
	// 关停时也可能回撤失败。保留上次失败的提示，不能用 SKIPPED 或 NOHOTSPOT 覆盖。
	if reason == "restore_failed" || reason == "tether_setting_failed" {
		it.Status, it.Fix = scWarn, "请检查守护日志、系统共享加速设置与权限，等待守护重试后复检"
		it.Detail = "上次守护记录显示系统共享加速设置未核验"
		if reason == "restore_failed" {
			it.Detail = "上次守护记录显示恢复未完成"
		}
		return it, nil, ""
	}
	if !current || !knownMode {
		it.Detail = "记录已过期、接口已变化或缺少本次启动的核验信息"
		return it, nil, ""
	}
	state := asString(g["offload_state"])
	if state == "SKIPPED" || state == "NOHOTSPOT" || mode == "off" {
		it.Value = "模式 " + mode + " · 未采样"
		if state == "NOHOTSPOT" {
			it.Value = "热点未开启"
		}
		return it, nil, ""
	}
	checked, _ := evidenceInteger(g["last_check"])
	it.Detail = scDur(now.Unix()-checked) + "前检查"
	sample := asString(g["sample_reason"])
	observed := g["sample_available"] == true && ((state == "ACTIVE" && sample == "tether_bpf_active") || ((state == "IDLE" || state == "CAPABLE") && sample == "ok"))
	fb, hasFallback := g["fallback_active"].(bool)
	if observed {
		it.Value = "模式 " + mode + " · 状态 " + state
	} else {
		state = ""
		it.Value = "模式 " + mode + " · 无可用流量样本"
	}
	switch {
	case reason != "" && reason != "ok" && reason != "node_missing" && reason != "unsupported_soc":
		it.Status = scWarn
		it.Detail += "。守护报告 " + scShort(reason, 64)
	case g["hwnat"] == "failed" || g["clsact"] == "failed" || g["clsact"] == "degraded":
		it.Status = scWarn
		it.Detail += "。硬件开关或流量挂钩未完全核实"
	case g["hwnat"] == "disabled" && !scHwnatConfirmed(g, hw, now):
		it.Status = scWarn
		it.Detail += "。联发科开关状态与最近一次检查不一致"
	case !observed:
		if scHasActiveControlPolicy(c) {
			it.Status = scWarn
		}
	case !hasFallback || reason != "ok":
		it.Status = scInfo
	case state == "ACTIVE" && (fb || mode != "auto" || scHasActiveControlPolicy(c)):
		it.Status = scWarn
	case !fb && (mode == "on" || g["slowpath"] != "n/a"):
		it.Status = scWarn
		it.Detail += "。守护操作未确认"
	case fb && !offloadIntervening(g):
		it.Status = scWarn
	case fb:
		it.Status = scOK
		it.Value += " · 守护已介入"
		it.Detail += "。实际限速效果仍需核对规则命中统计"
	default:
		it.Status = scOK
	}
	if it.Status == scWarn {
		it.Fix = "请检查守护日志，并对照实际流量与限速规则命中情况"
	}
	return it, g, state
}
