package main

import (
	"fmt"
	"strconv"
)

// 合并只迁入来源已有的设置。预检、在线要求和执行用同一份差异，
// 不能用控制器的手动基线推断目标此刻实际挂载的队列。
type mergeRulePlan struct {
	want, current              ruleState
	setLimit, setDelay, setSQM bool
	clearQoS, clearDelay       bool
}

func planMergeRules(want, current ruleState) mergeRulePlan {
	return mergeRulePlan{
		want: want, current: current,
		setLimit:   want.limit && !(current.limit && want.down == current.down && want.up == current.up),
		setDelay:   want.delay && !(current.delay && want.delayEq(current)),
		setSQM:     want.sqm && !current.sqm,
		clearQoS:   want.delay && !want.appQos && current.appQos,
		clearDelay: want.appQos && !want.delay && current.delay,
	}
}

func (p mergeRulePlan) queues() ruleState {
	return ruleState{
		delay:  p.want.delay || p.current.delay && !p.clearDelay,
		sqm:    p.want.sqm || p.current.sqm,
		appQos: p.want.appQos || p.current.appQos && !p.clearQoS,
	}
}

func (p mergeRulePlan) needsOnline() bool {
	return p.setLimit || p.setDelay || p.setSQM
}

type mergeRuleAction struct {
	name   string
	params map[string]string
}

func mergeRuleToggle(mac, name string, enabled bool) mergeRuleAction {
	return mergeRuleAction{name, map[string]string{"mac": mac, "enabled": strconv.FormatBool(enabled)}}
}

func (r ruleState) limitAction(mac string) mergeRuleAction {
	p := map[string]string{"mac": mac}
	if !r.limit {
		return mergeRuleAction{"rule_clear", p}
	}
	if r.down > 0 {
		p["rate_down"] = kbitRateStr(r.down)
	}
	if r.up > 0 {
		p["rate_up"] = kbitRateStr(r.up)
	}
	return mergeRuleAction{"rule_set", p}
}

func (r ruleState) delayAction(mac string) mergeRuleAction {
	if !r.delay {
		return mergeRuleAction{"delay_clear", map[string]string{"mac": mac}}
	}
	return mergeRuleAction{"delay_set", map[string]string{
		"mac": mac, "delay_ms": strconv.Itoa(r.delayMs),
		"jitter_ms": strconv.Itoa(r.jitterMs), "loss_pct": r.loss,
	}}
}

func (tx *mergeTransaction) stageRules(to string, old ruleState, plan mergeRulePlan) {
	var undos []mergeRuleAction
	run := func(forward, reverse mergeRuleAction) error {
		r := tx.ops.rule(forward.name, forward.params)
		// 失败的是数据面而配置已经提交时，也要先登记本步的逆操作再中止。
		state := r.stepState("config")
		if r.OK || state == actionStepVerified || state == actionStepApplied {
			undos = append(undos, reverse)
		} else if r.Status == actionStatusPartial {
			tx.warn("%s 配置未确认", forward.name)
		}
		if !r.OK {
			return fmt.Errorf("%s 执行失败 (%s)", forward.name, r.Status)
		}
		if r.Status == actionStatusPartial || r.Status == actionStatusPendingSync {
			tx.pending = append(tx.pending, forward.name+" 已保存，待同步")
		}
		return nil
	}
	toggle := func(action string, enabled bool) error {
		return run(mergeRuleToggle(to, action, enabled), mergeRuleToggle(to, action, !enabled))
	}
	tx.steps = append(tx.steps, mergeStep{name: "rules", do: func() error {
		want, cur := plan.want, plan.current
		if !cur.exists && (want.bl || want.limit || want.delay || want.sqm || want.wl || want.appQos) {
			// 新 MAC 原来没有规则条目，回滚最后再删掉本次创建的条目并释放 mark_id。
			undos = append(undos, mergeRuleAction{"rules_device_remove", map[string]string{"mac": to}})
		}
		before := len(undos)
		if want.bl && !cur.bl {
			if err := run(mergeRuleAction{"bl_add", map[string]string{"mac": to}}, mergeRuleAction{"bl_del", map[string]string{"mac": to}}); err != nil {
				return err
			}
		}
		if plan.setLimit {
			if err := run(want.limitAction(to), cur.limitAction(to)); err != nil {
				return err
			}
		}
		if plan.clearQoS { // force 时先给延迟模拟让出下行叶子队列。
			if err := toggle("app_qos_set", false); err != nil {
				return err
			}
		}
		if plan.setDelay {
			if err := run(want.delayAction(to), cur.delayAction(to)); err != nil {
				return err
			}
		}
		if plan.setSQM {
			if err := toggle("rule_sqm", true); err != nil {
				return err
			}
		}
		if want.wl && !cur.wl {
			if err := toggle("device_whitelist_set", true); err != nil {
				return err
			}
		}
		// v5.32 T1: 按应用分优先级此前不在 ruleState 里，合并会静默丢。
		// app_qos_set 只写 rules.json + run/app_limit.dirty，由看门狗重排，不要求在线。
		if plan.clearDelay {
			if err := run(want.delayAction(to), cur.delayAction(to)); err != nil {
				return err
			}
		}
		if want.appQos && !cur.appQos {
			if err := toggle("app_qos_set", true); err != nil {
				return err
			}
		}
		if len(undos) > before || old.exists || old.bl {
			tx.migrated["rules"] = true
		}
		return nil
	}, undo: func() {
		for i := len(undos) - 1; i >= 0; i-- {
			cmd := undos[i]
			if cmd.name == "rules_device_remove" && len(tx.warnings) > 0 {
				continue
			}
			if r := tx.ops.rule(cmd.name, cmd.params); !r.OK || r.Status == actionStatusPartial || r.Status == actionStatusPendingSync {
				tx.warn("%s 回退未确认", cmd.name)
			}
		}
	}})
}

func (tx *mergeTransaction) clearSourceRules(from string, oldObs ruleState) {
	oldClean := true
	clearOld := func(action string, p map[string]string) {
		if r := tx.ops.rule(action, p); !r.OK || r.Status == actionStatusPendingSync || r.Status == actionStatusPartial {
			oldClean = false
			tx.warn("%s 清理未核实", action)
		}
	}
	if oldObs.bl {
		clearOld("bl_del", map[string]string{"mac": from})
	}
	if oldObs.wl {
		clearOld("device_whitelist_set", map[string]string{"mac": from, "enabled": "false"})
	}
	if oldObs.sqm {
		clearOld("rule_sqm", map[string]string{"mac": from, "enabled": "false"})
	}
	if oldObs.limit {
		clearOld("rule_clear", map[string]string{"mac": from})
	}
	if oldObs.delay {
		clearOld("delay_clear", map[string]string{"mac": from})
	}
	// v5.32 T1: 旧设备的按应用分优先级也一并关掉(与 sqm/wl 同款清理)
	if oldObs.appQos {
		clearOld("app_qos_set", map[string]string{"mac": from, "enabled": "false"})
	}
	if oldObs.exists && oldClean {
		clearOld("rules_device_remove", map[string]string{"mac": from})
	}
}

// 拆分按归档精确恢复开关。一项失败后仍继续其余动作，最后统一尝试离线写回。
func applyRuleStateOnline(ops mergeOps, cur, want ruleState, mac string, warnings *[]string) error {
	allOK := true
	run := func(cmd mergeRuleAction) {
		r := ops.rule(cmd.name, cmd.params)
		if !r.OK {
			allOK = false
			*warnings = append(*warnings, cmd.name+" 恢复未核实")
		} else if r.Status == actionStatusPartial || r.Status == actionStatusPendingSync {
			*warnings = append(*warnings, cmd.name+" 已保存，待同步")
		}
	}
	if want.bl && !cur.bl {
		run(mergeRuleAction{"bl_add", map[string]string{"mac": mac}})
	} else if !want.bl && cur.bl {
		run(mergeRuleAction{"bl_del", map[string]string{"mac": mac}})
	}
	// 先关闭互斥对立项，避免开启另一项时报冲突。
	if cur.appQos && !want.appQos {
		run(mergeRuleToggle(mac, "app_qos_set", false))
	}
	if cur.delay && !want.delay {
		run(want.delayAction(mac))
	}
	plan := planMergeRules(want, cur)
	if plan.setLimit || !want.limit && cur.limit {
		run(want.limitAction(mac))
	}
	if plan.setDelay {
		run(want.delayAction(mac))
	}
	if want.appQos && !cur.appQos {
		run(mergeRuleToggle(mac, "app_qos_set", true))
	}
	if want.sqm != cur.sqm {
		run(mergeRuleToggle(mac, "rule_sqm", want.sqm))
	}
	if want.wl != cur.wl {
		run(mergeRuleToggle(mac, "device_whitelist_set", want.wl))
	}
	hasDev := want.exists || want.limit || want.delay || want.sqm || want.wl || want.appQos
	if !hasDev && cur.exists && allOK {
		run(mergeRuleAction{"rules_device_remove", map[string]string{"mac": mac}})
	}
	if !allOK {
		return ops.persistOfflineRule(mac, want)
	}
	return nil
}

// 在线走实时动作，离线经 rulesStore 一次写回。
func (e mergeEndpoint) restoreRule(h string, ops mergeOps, warnings *[]string) error {
	if lookupCurrentDeviceIP(h, e.mac) != "" {
		return applyRuleStateOnline(ops, e.observed, e.manual, e.mac, warnings)
	}
	return ops.persistOfflineRule(e.mac, e.manual)
}
