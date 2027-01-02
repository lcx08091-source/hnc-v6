package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// 两个编辑器各自整组写回。只对存储的定义编号，运行时用量、命中窗口、
// 重算和服务重启都不应使同一份表单过期。未设置也要有可比较的版本。
type policyRevisions struct {
	quota, schedule string
}

func policyRevision(data any) string {
	b, err := json.Marshal(data)
	if err != nil {
		// 已校验的配额与窗口可序列化。异常值不得匹配任何正常版本。
		return "invalid"
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func revisionsOf(pol *devicePolicy) (r policyRevisions) {
	if pol != nil {
		if pol.Quota != nil {
			r.quota = policyRevision(pol.Quota)
		}
		if len(pol.Schedule) > 0 {
			r.schedule = policyRevision(pol.Schedule)
		}
	}
	return r
}

func editorRevision(rev string) string {
	if rev == "" {
		return "none"
	}
	return rev
}

// 与实际写入共用 c.mu。旧客户端没有版本参数，有参数时即使清空也必须核对。
func checkPolicyRevision(p map[string]string, current string) *actionResp {
	if rev, ok := p["revision"]; ok && (rev != editorRevision(current) || current == "invalid") {
		return &actionResp{Error: "conflict", Detail: "配额或时段已更新，本次未保存，请刷新后重新编辑"}
	}
	return nil
}

func (v *limitView) setDefinition(pol *devicePolicy) {
	v.revisions = revisionsOf(pol)
	v.Quota, v.Schedule = nil, nil
	if pol == nil {
		return
	}
	if q := pol.Quota; q != nil {
		v.Quota = map[string]any{
			"daily_gb": q.DailyGB, "monthly_gb": q.MonthlyGB, "action": q.Action,
			"throttle_mbps": q.ThrottleDownMbps, "throttle_up_mbps": q.ThrottleUpMbps,
			"state": "unknown",
		}
	}
	if len(pol.Schedule) > 0 {
		v.Schedule = map[string]any{"windows": pol.Schedule, "active_window_index": -1}
	}
}

// 调用方同时持有 c.mu、c.viewMu。发布新定义时保留手动基线，撤掉上一次的
// 执行结论。等下一轮重算重新发布目标和核验结果，不等待调度器即可继续编辑。
func (c *limitCtl) publishDefinitionLocked(mac string) {
	prev := c.view[mac]
	v := limitView{manual: prev.manual, observation: prev.observation, policyPending: true}
	v.setDefinition(c.policies[mac])
	if v.revisions != prev.revisions {
		c.view[mac] = v
	}
}

func (c *limitCtl) policySavedLocked(mac string) policyRevisions {
	c.viewMu.Lock()
	c.publishDefinitionLocked(mac)
	saved := c.view[mac].revisions
	c.viewMu.Unlock()
	c.Poke()
	return saved
}
