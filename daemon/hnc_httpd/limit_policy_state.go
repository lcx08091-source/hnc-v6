package main

import (
	"fmt"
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
	s.LastObserved = o.Rule
	s.LastTargetUpKbit = o.TargetUpKbit
	s.resetAttempt()
	return true
}

// manualResult 只接收 dispatchAction 的手动动作。策略内部直接调执行器，
// 不会进入这里。调用者仍持 actionMu，先记录手动意图再允许下一轮调度。
func (c *limitCtl) manualResult(action, mac string, r actionResp) actionResp {
	if c == nil || !r.OK {
		return r
	}
	mac = strings.ToLower(mac)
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
	if s.observeRule(obs[mac], action) {
		c.dirty = true
		if err := c.saveStateLocked(time.Now(), false); err != nil {
			return failed(fmt.Sprintf("手动动作已执行，手动基线写入失败：%v", err))
		}
	}
	return r
}
