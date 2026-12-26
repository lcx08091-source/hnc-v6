package main

import "strings"

// parseEnabledParam 解析宽松布尔参数 (true|1|on|yes / false|0|off|no|"")。
// v6 review: 此解析 switch 在 SQM 与 global_shaper 两个 action 里逐字重复,
// 收敛为一处; 缺省值是 false, 非法取值 ok=false 由调用方拒绝。
func parseEnabledParam(p map[string]string) (value, ok bool) {
	switch strings.TrimSpace(strings.ToLower(p["enabled"])) {
	case "true", "1", "on", "yes":
		return true, true
	case "false", "0", "off", "no", "":
		return false, true
	default:
		return false, false
	}
}

// actionDeviceSQMSet 和弱网共用同一设备叶。弱网打开时允许预设或取消 SQM，
// 不抢占 netem；单应用需要把该类变成内部节点，因此拒绝同时启用。
func actionDeviceSQMSet(hncDir string, p map[string]string) actionResp {
	return queueWindow{}.setSQM(hncDir, p)
}

func (window queueWindow) setSQM(hncDir string, p map[string]string) actionResp {
	enabled, ok := parseEnabledParam(p)
	if !ok || strings.TrimSpace(p["enabled"]) == "" {
		return actionResp{Error: "bad params", Detail: "enabled must be true/false"}
	}
	d, r := window.start(hncDir, p["mac"])
	if d == nil {
		return r
	}
	conflict := d.owners.holds("", d.mac, d.mid, d.before)
	if enabled && conflict {
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "该设备正在使用单应用限速或应用优先级，请先关闭这些功能。"}
	}
	if enabled {
		if supported, known := tcHTBSupported(hncDir); known && !supported {
			return actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "tc_htb=false，低延迟需要 HTB 叶子类。"}
		}
	}
	fields := map[string]interface{}{"sqm_enabled": enabled}
	if d.old.active() || !enabled && (d.mid == 0 || conflict) {
		if err := d.writeFields(fields); err != nil {
			return actionResp{Error: "rules.json write failed", Detail: err.Error()}
		}
		if enabled {
			return actionResp{OK: true, Status: actionStatusPendingSync, Detail: "已保存低延迟设置，将在关闭弱网模拟后启用。", Steps: map[string]string{"sqm": actionStepPending}}
		}
		return actionResp{OK: true, Status: actionStatusApplied, Detail: "已取消低延迟设置。"}
	}

	if r = d.detectIface(); r.Error != "" {
		return r
	}
	if enabled {
		if r = d.allocate(delayCommandSeconds); r.Error != "" {
			return r
		}
	}
	// 先按本次是否可能需要移除队列、撤销编号，保留对应恢复时间。
	last := !enabled && anyToRuleBool(d.before["sqm_enabled"]) && !anyToRuleBool(d.before["limit_enabled"])
	budget := d.queueActionBudget(delayCommandSeconds, 40, last)
	if d.newMID {
		budget = d.firstQueueBudget(delayCommandSeconds)
	}
	r = d.applySQMWithin(enabled, budget)
	if !r.OK {
		if r.Status == actionStatusPartial {
			return d.compensateSQM(r)
		}
		if d.newMID && r.Error != "conflict" {
			return d.releaseNew(r, r.Error != "tc_busy")
		}
		return d.failedQueueResult(r, r.Error == "tc_busy" || r.stepState("sqm") == actionStepUnsupported)
	}

	// 最后一个设备策略撤销时同时撤销 HTB 和 MARK。已设限速或黑名单时必须保留。
	if last && !rulesStore.IsBlacklisted(hncDir, d.mac) {
		if rc, out := d.removeLastQueue(); rc != 0 {
			return d.compensateSQM(delayTCFailure("sqm clear failed", rc, out))
		} else if !delayRateCleared(out, false) {
			return d.compensateSQM(actionResp{Error: "sqm clear failed", Detail: "设备队列移除结果未经核实，保留设备标记。"})
		}
		if err := d.iptables("unmark"); err != nil {
			return d.compensateSQM(actionResp{Error: "unmark failed", Detail: err.Error()})
		}
		fields["mark_id"] = 0
	}
	if err := d.writeFields(fields); err != nil {
		return d.compensateSQM(actionResp{Error: "rules.json write failed", Detail: err.Error()})
	}
	if !d.completeQueueRepair(fields) {
		return d.savedQueuePending()
	}
	if enabled || d.unmarked {
		notifyOffloadLimit(hncDir, d.mac, enabled)
	}
	return d.releaseResult(r)
}

func (d *delayChange) applySQM(enabled bool) actionResp {
	return d.applySQMWithin(enabled, delayCommandSeconds)
}

func (d *delayChange) applySQMWithin(enabled bool, budget int) actionResp {
	want := "off"
	if enabled {
		want = "on"
	}
	rc, out := d.runTCWithin(budget, "set_sqm", want)
	switch rc {
	case 0:
	case 11, 12:
		if out == delayBudgetExhausted {
			return actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: out}
		}
		return actionResp{Error: "tc_busy", Status: actionStatusFailed, Detail: "流量控制队列正在更新，请稍后重试。"}
	case 13:
		return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "弱网或应用策略正在占用设备队列。"}
	case 66, 67:
		r := actionResp{Error: "unsupported", Status: actionStatusUnsupported, Detail: "当前内核缺少 HTB 或可用的低延迟队列。"}
		// 仅接受与退出码一致的明确回执。67 在脚本核实叶子已恢复后才返回。
		// 缺失、重复或与方向回执冲突时，解除弱网仍须按失败补偿。
		mode, ok := singleQueueValue(out, "SQM_APPLY_MODE=")
		if enabled && ok && (rc == 66 && mode == "unsupported" || rc == 67 && mode == "no_aqm") &&
			!strings.Contains(out, "SQM_QDISC=") && !strings.Contains(out, "SQM_QDISC_UP=") {
			r = r.withStep("sqm", actionStepUnsupported)
		}
		return r
	default:
		status := actionStatusFailed
		if rc == 14 || rc == 124 || rc == 125 || rc == 75 || rc < 0 {
			status = actionStatusPartial
		}
		return actionResp{Error: "sqm apply failed", Status: status, Detail: "设备低延迟队列更新失败。" + strings.TrimSpace(out)}
	}
	mode, _ := singleQueueValue(out, "SQM_APPLY_MODE=")
	// 关闭及仅下行模式也必须拒绝多余的上行回执，不能把歧义视为“未报告”。
	hasDown := strings.Contains(out, "SQM_QDISC=")
	hasUp := strings.Contains(out, "SQM_QDISC_UP=")
	if !enabled && mode == "off" && !hasDown && !hasUp {
		return actionResp{OK: true, Status: actionStatusVerified, Detail: "sqm=false", Steps: map[string]string{"sqm": actionStepVerified}}
	}
	q := sqmQdiscFromOutput(out)
	up, _ := singleQueueValue(out, "SQM_QDISC_UP=")
	if enabled && validSQMQueue(q) {
		if mode == "on" && validSQMQueue(up) {
			return actionResp{OK: true, Status: actionStatusVerified, Detail: "sqm=true qdisc=" + q + " uplink=" + up, Steps: map[string]string{"down": actionStepVerified, "up": actionStepVerified}}
		}
		if mode == "egress_only" && !hasUp {
			return actionResp{OK: true, Status: actionStatusPartial, Detail: "低延迟仅应用于下行，qdisc=" + q, Steps: map[string]string{"down": actionStepApplied, "up": actionStepUnsupported}}
		}
	}
	return actionResp{Error: "sqm apply failed", Status: actionStatusPartial, Detail: "低延迟脚本未返回有效的队列结果。"}
}

func (d *delayChange) compensateSQM(r actionResp) actionResp {
	if d.releaseUncertain || d.queueUncertain {
		return d.pending(r)
	}
	if d.newMID {
		return d.releaseNew(r, true)
	}
	dm, _, err := rulesStore.limitDeviceAndSlot(d.dir, d.mac)
	if err != nil || !d.stillOwns(dm) || anyToRuleBool(dm["sqm_enabled"]) != anyToRuleBool(d.before["sqm_enabled"]) {
		return d.pending(r)
	}
	d.refreshIP()
	if d.unmarked && d.iptables("mark") != nil {
		return d.pending(r)
	}
	old := d.applySQM(anyToRuleBool(d.before["sqm_enabled"]))
	if !old.OK || old.Status != actionStatusVerified || !d.ownerCurrent() {
		return d.pending(r)
	}
	return d.failedQueueResult(r.withStatus(actionStatusFailed).withStep("rollback", actionStepCompensated), true)
}

func singleQueueValue(out, key string) (string, bool) {
	var found bool
	var value string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key) {
			if found {
				return "", false
			}
			value = strings.TrimPrefix(line, key)
			found = true
		}
	}
	return value, found
}

func validSQMQueue(q string) bool {
	switch q {
	case "cake", "fq_codel", "fq", "sfq":
		return true
	}
	return false
}

func sqmQdiscFromOutput(out string) string {
	q, _ := singleQueueValue(out, "SQM_QDISC=")
	return q
}
