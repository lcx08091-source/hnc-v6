package main

import (
	"context"
	"fmt"
	"time"
)

// Use the same durable journal and timer as the older cmd phone path. The
// typed bridge checks both USER masks and the selected subscription in its
// own process immediately before dispatch, rather than writing by position.
func (c *radioTrialController) startCard(ctx context.Context, token string, enable bool) (radioPreferenceStatus, error) {
	cards := c.cards
	c.cards = cardSession{}
	i := -1
	for j, t := range cards.tickets {
		if t != "" && t == token {
			i = j
		}
	}
	stale := func() (radioPreferenceStatus, error) {
		return c.status("conflict", errRadioStale.Error(), radioReading{}), errRadioStale
	}
	if i < 0 || !cards.frame.ready() || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 {
		return stale()
	}
	// The original ticket can be nearly a minute old. Observe which
	// connection is actually at risk now, without targeting by data role.
	fresh, ok := parseCardFrame(c.bridge(ctx, "READ"))
	if !ok || ctx.Err() != nil {
		return stale()
	}
	if !sameCards(cardMap{frame: cards.frame}, cardMap{frame: fresh}) {
		// The ticket was valid, but this is now a different subscription
		// or preference. Report the pre-dispatch conflict just like SET.
		return c.status("conflict", cardReason("CHANGED")+" 未发起写入。", radioReading{}), nil
	}
	cards.frame = fresh
	selected, peer := cards.frame.slots[i], cards.frame.slots[1-i]
	if selected.binding == "" || radioComparable(selected.mask)&radioLTE == 0 || (selected.mask&radioNR != 0) == enable {
		return stale()
	}
	deadline := time.Now().Add(radioTrialDuration)
	p := radioPending{
		Bridge: true, Slot: i + 1, ID: selected.binding, Before: selected.mask, Target: selected.mask ^ radioNR,
		Peer: peer.binding, PeerBefore: peer.mask, HadData: cards.frame.active == i+1 && selected.link == "UP",
		WatchUntil: deadline.UnixMilli(),
	}
	if err := c.save(p); err != nil {
		return c.status("conflict", errRadioJournal.Error(), radioReading{}), err
	}
	if ctx.Err() != nil || !c.ownsRecord() || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 {
		return c.finish("conflict", errRadioStale.Error(), radioReading{}), errRadioStale
	}
	c.deadline, c.uncertainUntil, c.token = deadline, deadline, radioChallenge()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	other := p.Peer
	if other == "" {
		other = "-"
	}
	result := c.bridge(ctx, fmt.Sprintf("SET %d %s %d %d %s %d", p.Slot, p.ID, p.Before, p.Target, other, p.PeerBefore))
	if cardNotSent(result) {
		return c.finish("conflict", cardReason(result)+" 未发起写入。", radioReading{}), nil
	}
	if result == "REJECTED" {
		return c.finish("conflict", cardReason(result)+" 未执行恢复，请核对原卡偏好。", radioReading{slot: p.Slot}), nil
	}
	if result == "ACK" {
		// A successful Binder call does not guarantee that USER has changed.
		if ctx.Err() == nil {
			v := c.inspectCards(ctx, false)
			if v.State == "trial" {
				c.nextInspect = time.Now().Add(5 * time.Second)
			}
			return v, nil
		}
	}
	// The setter may have acted even after an exception or browser timeout.
	// Never retry it. Reconcile from a fresh process and guard delayed writes.
	return c.recover(), nil
}

func (c *radioTrialController) cardStatus(detail string, r radioReading) radioPreferenceStatus {
	if c.trial == nil || c.loadFailed {
		return c.status("conflict", errRadioJournal.Error(), radioReading{})
	}
	if c.token == "" {
		c.token = radioChallenge()
	}
	if r.id != c.trial.ID {
		r = radioReading{slot: c.trial.Slot}
	}
	v := c.status("recovering", detail, r)
	v.PerCard = true
	v.Token = c.token
	v.CanRestore = true
	return v
}

func (c *radioTrialController) cardTrialStatus(f cardFrame) radioPreferenceStatus {
	slot := c.trial.Slot
	v := c.cardStatus("已读回试用偏好，实际驻留取决于网络。", f.reading(slot))
	if v.State != "recovering" {
		return v
	}
	left := radioRemaining(c.deadline)
	if left <= 0 {
		v.Detail = "正在核对原卡并尝试恢复。"
		return v
	}
	v.State = "trial"
	v.Seconds = int((left + time.Second - 1) / time.Second)
	v.CanKeep = f.guard == "OK" && c.cards.downSince.IsZero()
	if !c.cards.downSince.IsZero() {
		v.Detail = "已检测到原上网卡断网。持续约 15 秒会提前尝试恢复，可点「刷新偏好」核对。"
	}
	return v
}

const cardReplacedDetail = "原卡偏好已由系统或其他工具改动，未覆盖当前值。"

// 桥已核对同一订阅和完整掩码。出现第三值即放弃恢复权，
// 不能在重新读取时又把恰好相同的试用值当成本次写入。
func (p *radioPending) cardExternallyChanged(f cardFrame) bool {
	s := f.slots[p.Slot-1]
	return s.binding == p.ID && radioComparable(s.mask) != radioComparable(p.Target) &&
		radioComparable(s.mask) != radioComparable(p.Before)
}

func (c *radioTrialController) inspectCards(ctx context.Context, keep bool) radioPreferenceStatus {
	p := c.trial
	if p == nil || !p.Bridge || c.loadFailed || !c.ownsRecord() {
		c.loadFailed = true
		return c.status("conflict", errRadioJournal.Error(), radioReading{})
	}
	if radioRemaining(c.deadline) <= 0 || c.bridge == nil {
		return c.recover()
	}
	op := "CHECK"
	if keep {
		op = "READ"
	}
	f, ok := parseCardFrame(c.bridge(ctx, op))
	s := f.slots[p.Slot-1]
	if ok && p.cardExternallyChanged(f) {
		return c.finish("conflict", cardReplacedDetail, f.reading(p.Slot))
	}
	if !ok || ctx.Err() != nil || s.binding != p.ID || radioComparable(s.mask) != radioComparable(p.Target) ||
		!f.peerOK(p) || f.guard != "OK" || radioRemaining(c.deadline) <= 0 {
		return c.recover()
	}
	// A trial starting with no data connection is valid. Only treat a
	// sustained, positively observed loss of the original data link as loss.
	// During failover Android can temporarily withdraw the active role or
	// move it to the peer. Keep watching the originally connected card.
	if p.HadData && s.link == "DOWN" {
		if c.cards.downSince.IsZero() {
			c.cards.downSince = time.Now()
		}
		if radioRemaining(c.cards.downSince.Add(15*time.Second)) <= 0 {
			return c.recover()
		}
	} else {
		c.cards.downSince = time.Time{}
	}
	c.cards.frame = f
	c.uncertainUntil = time.Time{}
	v := c.cardTrialStatus(f)
	if keep {
		if !v.CanKeep || ctx.Err() != nil || radioRemaining(c.deadline) <= 0 {
			return c.recover()
		}
		return c.finish("kept", "已回读并保留所选卡的 5G 偏好。", f.reading(p.Slot))
	}
	return v
}

// An automatic retry is bounded and always preceded by a fresh read of the
// exact trial state. A user may explicitly retry after fixing a permission
// or call issue. Changes made outside HNC are never overwritten.
const cardAutoRestores = 3

func (c *radioTrialController) reconcileCards(ctx context.Context, write, manual bool) radioPreferenceStatus {
	p := c.trial
	if p == nil || !p.Bridge || c.loadFailed || !c.ownsRecord() {
		c.loadFailed = true
		return c.status("conflict", errRadioJournal.Error(), radioReading{})
	}
	if c.bridge == nil {
		return c.cardStatus("需原卡与 Android 电话服务，请在系统设置核对。", radioReading{})
	}
	read := func() (cardFrame, radioReading, string) {
		raw := c.bridge(ctx, "CHECK")
		f, ok := parseCardFrame(raw)
		// 读取成功后请求恰好取消也要记住冲突。其余取消不允许继续恢复。
		if !ok || ctx.Err() != nil && !p.cardExternallyChanged(f) {
			return f, radioReading{}, cardReason(raw)
		}
		r := f.reading(p.Slot)
		if r.id != p.ID {
			return f, radioReading{}, "原卡当前无法核对，未向其他卡写入。请保留原卡并重试。"
		}
		return f, r, ""
	}
	f, r, reason := read()
	if reason != "" {
		return c.cardStatus(reason, r)
	}
	if radioComparable(r.mask) == radioComparable(p.Target) {
		if f.guard != "OK" {
			return c.cardStatus(cardReason(f.guard)+" 等待恢复。", r)
		}
		if !write || (!manual && p.Attempts >= cardAutoRestores) {
			return c.cardStatus("原卡仍为试用偏好，请点恢复或在系统设置核对。", r)
		}
		marked := *p
		marked.Attempts = min(cardAutoRestores, p.Attempts+1)
		marked.WatchUntil = 0
		if c.save(marked) != nil || !c.ownsRecord() || ctx.Err() != nil {
			return c.cardStatus("恢复记录未能核对，请在系统设置检查。", r)
		}
		c.uncertainUntil = time.Time{}
		result := c.bridge(ctx, fmt.Sprintf("RESTORE %d %s %d %d", p.Slot, p.ID, p.Target, p.Before))
		if result == "NOT_SENT MASK_REPLACED" {
			return c.finish("conflict", cardReplacedDetail, radioReading{slot: p.Slot})
		}
		f, r, reason = read()
		if reason != "" {
			return c.cardStatus(reason, r)
		}
	}
	switch radioComparable(r.mask) {
	case radioComparable(p.Target):
		return c.cardStatus("恢复尚未生效，请稍后核对。", r)
	case radioComparable(p.Before):
		if radioRemaining(c.uncertainUntil) > 0 {
			return c.cardStatus("暂时读到原值，正在核对可能迟到的系统变更。", r)
		}
	default:
		return c.finish("conflict", cardReplacedDetail, r)
	}
	// The bridge reads the mask twice and checks subscription continuity.
	if !f.peerOK(p) {
		return c.finish("conflict", "已恢复所选卡。另一卡与试用前不一致或无法核对，未向它写入。", r)
	}
	if r.mask != p.Before {
		return c.finish("restored", "已恢复原许可。系统转换了 LTE 与 LTE_CA 的等价表示。", r)
	}
	return c.finish("restored", "已核对所选卡的原始用户偏好。", r)
}

func (c *radioTrialController) restoreCard(manual bool) radioPreferenceStatus {
	c.deadline = time.Time{}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	return c.reconcileCards(ctx, true, manual)
}
