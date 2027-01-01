package main

import "crypto/rand"

// 同一服务只保留最近一次明确改变手动值的回执，由 viewMu 保护。
// 自动策略会反复重写实际名单，所以不能用整份 rules.json 的版本代替手动值。
type manualBlockChange struct {
	mac, token string
	blocked    bool
}

// 手动值和当前名单允许不同，但读回必须与控制器发布的这一轮相符。
// 没有接管记录的普通设备直接使用当前名单。调用方持有 viewMu。
func (c *limitCtl) manualBlockLocked(mac string, observed bool) (bool, bool) {
	if c.fileIssue != "" || c.viewIssue != "" {
		return false, false
	}
	v, exists := c.view[mac]
	if !exists {
		return observed, true
	}
	if v.manual == nil || v.observation.Rule.Blocked != observed {
		return false, false
	}
	return v.manual.Blocked, true
}

// 调用方持有 actionMu。控制器内部直接调用执行器，不产生也不消费手动撤销凭据。
func (s *server) manualBlacklist(action string, p map[string]string) actionResp {
	c, mac := s.limitCtl, p["mac"]
	blocked := action == "bl_add"
	token, undo := p["undo_token"]
	before, known := false, false
	if c != nil && macRE.MatchString(mac) {
		obs, _, ok := readPolicyRules(s.hncDir)
		c.viewMu.Lock()
		if ok {
			before, known = c.manualBlockLocked(mac, obs[mac].Rule.Blocked)
		}
		prev := c.blockUndo
		if undo && (len(p) != 2 || token == "" || token != prev.token || mac != prev.mac || !known || before != prev.blocked || before == blocked) {
			c.viewMu.Unlock()
			return undoConflict()
		}
		c.blockUndo = manualBlockChange{}
		c.viewMu.Unlock()
	} else if undo {
		return undoConflict()
	}
	apply := actionBLDel
	if blocked {
		apply = actionBLAdd
	}
	r := c.manualResult(action, p, apply(s.hncDir, p))
	if !undo && known && before != blocked && r.OK && r.Status == actionStatusVerified {
		r.UndoToken = rand.Text()
		c.viewMu.Lock()
		c.blockUndo = manualBlockChange{mac: mac, token: r.UndoToken, blocked: blocked}
		c.viewMu.Unlock()
	}
	return r
}
