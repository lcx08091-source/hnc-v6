package main

import (
	"fmt"
	"maps"
	"strings"
	"time"
)

// limitObservation 只描述 rules.json 里能读到的事实。上行降级时，配置里实际
// 下发的上行为 0。用户希望恢复的上行另存，不能拿这个值证明已经下发。
type limitObservation struct {
	Rule         limitRule
	Pending      bool
	TargetUpKbit int
}

func (o limitObservation) manualRule() limitRule {
	r := o.Rule
	if o.TargetUpKbit > 0 {
		r.UpKbit = o.TargetUpKbit
	}
	return r
}

// applied / verified 是执行结论，不能从配置值相同推导出来。用户重新编辑，
// 或尚未执行的临时时段已经结束时，上一轮的错误、待同步及其退避一并失效。
func (s *ctlDevState) resetAttempt() {
	s.LastErr = ""
	s.LastApplyStatus = ""
	s.LastApplySteps = nil
	s.LastApplyAt = 0
	s.lastApplyMono, s.lastApplyBoot = 0, 0
	s.LastTried = limitRule{}
	s.RetryCount = 0
}

// observeRule 只采纳用户改动的那部分。手动黑名单与速率独立，决不能把
// 时段速率或配额封锁捎入另一项手动操作。API 主动操作即便与当前值相同
// 也算新意图。外部文件改动没有动作名，只采纳和上轮不同的字段。
func (s *ctlDevState) observeRule(o limitObservation, action string) bool {
	old := s.LastObserved
	interrupted := s.Applying
	s.Applying = nil
	if interrupted != nil {
		// 覆盖前的手动基线已经落盘。若进程被杀或执行后的读回失败，
		// 当前配置可能仅有某一个方向变更，还可能是上行降级写入的 0。
		// 仅识别本次尝试能产生的变化，其他外部修改仍然要采纳。
		if o.Rule.DownKbit == interrupted.DownKbit {
			old.DownKbit = o.Rule.DownKbit
		}
		if o.Rule.UpKbit == interrupted.UpKbit ||
			(interrupted.UpKbit > 0 && o.Rule.DownKbit == interrupted.DownKbit && o.Rule.UpKbit == 0) {
			old.UpKbit = o.Rule.UpKbit
			// 自动规则覆盖手动降级时会清掉补挂标记。断电后不能把
			// 本次尝试主动清除标记理解为用户撤回了原有上行目标。
			if o.Rule.DownKbit == interrupted.DownKbit && o.TargetUpKbit == 0 {
				s.LastTargetUpKbit = 0
			}
		}
		if o.Rule.Blocked == interrupted.Blocked {
			old.Blocked = o.Rule.Blocked
		}
		s.LastObserved = old
	}

	forceRate := action == "rule_set" || action == "rule_clear"
	forceBlock := action == "bl_add" || action == "bl_del"
	down := !s.Adopted || forceRate || o.Rule.DownKbit != old.DownKbit
	up := !s.Adopted || forceRate || o.Rule.UpKbit != old.UpKbit || o.TargetUpKbit != s.LastTargetUpKbit
	block := !s.Adopted || forceBlock || o.Rule.Blocked != old.Blocked
	if !down && !up && !block {
		return interrupted != nil
	}
	if down {
		s.Base.DownKbit = o.Rule.DownKbit
		s.LastDesired.DownKbit = o.Rule.DownKbit
	}
	if up {
		s.Base.UpKbit = o.manualRule().UpKbit
		s.LastDesired.UpKbit = o.Rule.UpKbit
	}
	if block {
		s.Base.Blocked = o.Rule.Blocked
		s.LastDesired.Blocked = o.Rule.Blocked
	}
	s.Adopted = true
	s.Receipt = quotaReceipt{}
	s.LastObserved = o.Rule
	s.LastTargetUpKbit = o.TargetUpKbit
	s.resetAttempt()
	return true
}

// 整机限速落盘后，应用子树通知或脚本回执仍可能失败。核实当前持久目标
// 与本次请求相同才采纳这一手动基线。上行降级时比较保留的目标。
func confirmedManualRate(action string, p map[string]string, o limitObservation) bool {
	if o.Pending {
		return false
	}
	if action == "rule_clear" {
		return o.manualRule().sameLimit(limitRule{})
	}
	if action != "rule_set" || p["rate_down"] == "" && p["rate_up"] == "" {
		return false
	}
	down, ed := rateToMbpsStr(p["rate_down"])
	up, eu := rateToMbpsStr(p["rate_up"])
	want := limitRule{DownKbit: mbpsToKbit(numOf(down)), UpKbit: mbpsToKbit(numOf(up))}
	return ed == nil && eu == nil && o.manualRule().sameLimit(want)
}

// manualResult 只接收 dispatchAction 的手动动作。策略内部直接调执行器，
// 不会进入这里。调用者仍持 actionMu，先记录手动意图再允许下一轮调度。
func (c *limitCtl) manualResult(action string, p map[string]string, r actionResp) actionResp {
	committed := r.Steps["readback"] == actionStepVerified || r.Steps["config"] == actionStepVerified
	partialRate := (action == "rule_set" || action == "rule_clear") && r.Status == actionStatusPartial &&
		(r.Steps["reconcile"] == actionStepVerified || committed && r.Steps["app_limits"] == actionStepFailed)
	if c == nil || !r.OK && !partialRate {
		return r
	}
	mac := strings.ToLower(p["mac"])
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.st.Devices[mac]
	// 从未收到过自动覆盖的设备，下一轮以 rules.json 为初值即可。
	if s == nil || !s.Adopted {
		return r
	}
	failed := func(detail string) actionResp {
		c.Poke()
		return actionResp{Error: "partial", Status: actionStatusPartial, Detail: detail, Steps: r.Steps}.withStep("manual_base", actionStepFailed)
	}
	obs, _, ok := readPolicyRules(c.hncDir)
	if !ok {
		return failed("手动动作已执行，未能读回规则确认手动基线")
	}
	if !r.OK && !confirmedManualRate(action, p, obs[mac]) {
		return r
	}
	if s.observeRule(obs[mac], action) {
		c.dirty = true
		// 手动采纳了与临时策略相同的值时，规则读回也不会变化。
		// 发布独立副本，避免在下一次 tick 前仍把旧基线交给编辑器。
		c.viewMu.Lock()
		if v, exists := c.view[mac]; exists {
			base := s.Base
			v.manual = &base
			if o := obs[mac]; o != v.observation {
				// 只发布本次规则读回。撤销可能早于下一轮调度，旧核验结果也要失效。
				v.observation = o
				if v.Effective != nil {
					v.Effective = maps.Clone(v.Effective)
					v.Quota = maps.Clone(v.Quota)
					v.outcome(o, true, false, "", "", nil)
				}
			}
			c.view[mac] = v
		}
		c.viewMu.Unlock()
		if err := c.saveStateLocked(time.Now(), false); err != nil {
			return failed(fmt.Sprintf("手动动作已执行，手动基线写入失败：%v", err))
		}
	}
	return r
}

const (
	limitStateSaved       = "saved" // 只有配置值，本次运行未确认已下发
	limitStateUnavailable = "unavailable"
)

// 规则文件还兼容旧版速率字段，设备行只认显式开关。两者按同一方式换算目标。
func observedLimit(row map[string]any, enabled bool) limitObservation {
	o := limitObservation{Pending: truthy(row["limit_pending_sync"])}
	if enabled {
		o.Rule.DownKbit = mbpsToKbit(numOf(row["down_mbps"]))
		o.Rule.UpKbit = mbpsToKbit(numOf(row["up_mbps"]))
		o.TargetUpKbit = mbpsToKbit(numOf(row["limit_target_up_mbps"]))
	}
	return o
}

func appliedStatus(st string) bool {
	return st == actionStatusApplied || st == actionStatusVerified
}

// 手动基线只随可信读回发布。上次成功的目标与当前期望不同，不能复用成功结论。
func (v *limitView) policyOutcome(s *ctlDevState, o limitObservation, rulesOK, online bool) {
	available := rulesOK && s.Applying == nil
	if available && s.Adopted {
		base := s.Base
		v.manual = &base
	}
	st := s.LastApplyStatus
	if st == "" && s.LastErr != "" {
		st = actionStatusFailed
	}
	if appliedStatus(st) && s.LastDesired != v.goal {
		st = limitStateSaved
	}
	v.outcome(o, available, online, st, s.LastErr, s.LastApplySteps)
}

// 模拟配额的 applied 表示按规则会触发，绝不能标作真机已执行或已核验。
func (v *limitView) simulatedOutcome() {
	for _, m := range []map[string]any{v.Effective, v.Quota} {
		if m != nil {
			m["sim"], m["enforced"], m["apply_state"] = true, false, applyStateSimulated
			m["verified"], m["pending_sync"] = false, false
		}
	}
	v.Effective["applied"] = false
	if v.Quota != nil {
		v.Quota["applied"] = v.Quota["triggered"] == true
	}
	if v.Schedule != nil {
		v.Schedule["sim"] = true
	}
}

// outcome 统一手动、离线及自动策略视图。observed 仅为规则读回，内核核验
// 必须有本轮操作的明确结论。不可读、过期或只写了预设均不能显示成功。
func (v *limitView) outcome(o limitObservation, available, online bool, state, detail string, steps map[string]string) {
	v.observation = o
	e := v.Effective
	pending := state == actionStatusPendingSync || o.Pending
	release := available && o.Rule.Blocked && !v.goal.Blocked
	if state == "" {
		state = limitStateSaved
	}
	if appliedStatus(state) && (v.goal != o.Rule || !online && !v.goal.Blocked && (v.goal.DownKbit > 0 || v.goal.UpKbit > 0)) {
		state = limitStateSaved
	}
	if available {
		e["observed"] = map[string]any{"down_mbps": kbitToMbps(o.Rule.DownKbit), "up_mbps": kbitToMbps(o.Rule.UpKbit), "blocked": o.Rule.Blocked}
		if applyStatusRank(state) < applyStatusRank(actionStatusPartial) {
			switch {
			case o.TargetUpKbit > 0:
				state = actionStatusPartial
				if steps == nil {
					steps = map[string]string{"up": actionStepUnsupported}
					if pending {
						steps["down"] = actionStepPending
					}
				}
			case pending:
				state = actionStatusPendingSync
			}
		}
	} else {
		state = limitStateUnavailable
		steps = nil
		delete(e, "observed")
	}
	if release {
		steps = maps.Clone(steps)
		if steps == nil {
			steps = map[string]string{}
		}
		steps["block"] = actionStepPending
	}
	if detail != "" {
		e["apply_error"] = detail
	} else {
		delete(e, "apply_error")
	}
	if len(steps) > 0 {
		e["steps"] = steps
	} else {
		delete(e, "steps")
	}
	e["observation_available"] = available
	e["blocked_pending_release"] = release
	e["apply_state"] = state
	e["pending_sync"] = pending
	e["applied"] = appliedStatus(state)
	e["verified"] = state == actionStatusVerified
	if q := v.Quota; q != nil {
		q["apply_state"] = state
		q["pending_sync"] = pending
		q["applied"] = q["triggered"] == true && appliedStatus(state)
		q["verified"] = q["triggered"] == true && state == actionStatusVerified
	}
}

// annotateDevices 逐行合并快照。手动操作与下一轮策略计算之间，设备行
// 可能更新得更早，此时不能再展示上轮成功。读请求不修改共享视图。
func (c *limitCtl) annotateDevices(rows []map[string]interface{}, rulesOK ...bool) {
	if c == nil {
		return
	}
	available := len(rulesOK) == 0 || rulesOK[0]
	c.viewMu.RLock()
	defer c.viewMu.RUnlock()
	for _, row := range rows {
		mac := strings.ToLower(asString(row["mac"]))
		online, hasOnline := row["online"].(bool)
		o := observedLimit(row, truthy(row["limit_enabled"]))
		o.Rule.Blocked = asString(row["status"]) == "blocked"
		v, exists := c.view[mac]
		if !exists || v.Effective == nil {
			// 立即发布的定义可能由多个读请求共享。outcome 只改本行的副本。
			v.Quota = maps.Clone(v.Quota)
			reason := "manual"
			if o.Rule.Blocked {
				reason = "block"
			}
			v.goal = o.manualRule()
			if !available || v.observation != o {
				v.manual = nil
			} else if v.manual != nil {
				v.goal.DownKbit, v.goal.UpKbit = v.manual.DownKbit, v.manual.UpKbit
			}
			v.Effective = effView(effectiveResult{Rule: v.goal, Reason: reason})
			if row["sim"] == true {
				v.Effective["sim"], v.Effective["enforced"] = true, false
				v.Effective["apply_state"] = applyStateSimulated
			} else {
				v.outcome(o, available, online, "", "", nil)
			}
		} else if row["sim"] != true && v.Effective["sim"] != true {
			_, hasStatus := row["status"]
			stale := hasStatus && o != v.observation
			if stale {
				v.manual = nil
			}
			lostOnline := hasOnline && !online && v.Effective["applied"] == true && !v.goal.Blocked
			if !available || stale || lostOnline {
				v.Effective = maps.Clone(v.Effective)
				v.Quota = maps.Clone(v.Quota)
				v.outcome(o, available, online, "", "", nil)
			}
		}
		issue := c.fileIssue
		if issue == "" {
			issue = c.viewIssue
		}
		if issue != "" && row["sim"] != true {
			v.Effective = maps.Clone(v.Effective)
			v.Quota = maps.Clone(v.Quota)
			v.outcome(o, false, online, "", issue, nil)
		}
		if v.policyPending {
			v.Effective["policy_pending"] = true
		}
		row["quota_revision"] = editorRevision(v.revisions.quota)
		row["schedule_revision"] = editorRevision(v.revisions.schedule)
		row["quota"], row["schedule"] = nil, nil
		if v.Quota != nil {
			row["quota"] = v.Quota
		}
		if v.Schedule != nil {
			row["schedule"] = v.Schedule
		}
		// 编辑和撤销需要原手动设置。只随同一轮可信规则发送，
		// 保留顶层实际规则和 effective 的临时目标。
		if available && issue == "" && row["sim"] != true {
			manual, known := c.manualBlockLocked(mac, o.Rule.Blocked)
			status := asString(row["status"])
			known = known && (status == "blocked" || status == "allowed")
			if exists && (v.manual != nil || known) {
				v.Effective = maps.Clone(v.Effective)
			}
			if v.manual != nil {
				v.Effective["manual_limit"] = map[string]any{
					"down_mbps": kbitToMbps(v.manual.DownKbit),
					"up_mbps":   kbitToMbps(v.manual.UpKbit),
				}
			}
			if known {
				v.Effective["manual_blocked"] = manual
			}
		}
		row["effective"] = v.Effective
	}
}
