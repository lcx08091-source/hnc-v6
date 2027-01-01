package main

import (
	"context"
	"time"

	"hnc_httpd/internal/qmibands"
)

const modemRecoveryBudget = 26 * time.Second

// Every SET is followed by a new client/GET. ACKs can arrive before a
// modem or HAL has published its new state. A missing callback is not a
// reason to send the SET again.
func waitLockReadback(ctx context.Context) bool {
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

type lockObservation struct {
	snapshot                        *qmibands.ControlSnapshot
	emptyNR, replaced               bool
	route                           qmibands.DataRoute
	original, applied, owned, other bool
	raw                             string // transient, for expected-state comparison inside the HAL helper
	why                             string
}

func (c *radioTrialController) observeLock(ctx context.Context, p *radioPending, m cardMap) lockObservation {
	var v lockObservation
	replaced := false
	if q := p.Modem.QMI; q != nil {
		s, why := c.getControl(ctx)
		if why != "" {
			v.why = why
			return v
		}
		if routedClient(m, s, p.Slot) != q.Client || s.UIM != q.Base.UIM {
			v.why = "当前订阅与原卡映射不一致，请检查卡槽和上网卡。"
			return v
		}
		v.snapshot = s
		v.route = s.DataRoute
		replaced = q.Replaced(*s)
		v.original, v.applied, v.owned = q.Original(*s), q.Applied(*s), q.CanRestore(*s)
		// A legitimate data handover is not a change of radio policy.
		base := q.Base
		base.DataRoute = s.DataRoute
		if q.ExplicitNREmpty(*s) {
			// A typed empty lock is stronger evidence than a receipt.
			base.NRAckOnly[q.Client-1] = false
			base.NRKeys[q.Client-1] = "empty"
			v.original, v.emptyNR = true, true
		}
		v.other = v.original && !base.Same(*s)
	} else {
		v.raw, v.why = c.getRanges(ctx, p.Slot, p.ID, true)
		if v.why != "" {
			return v
		}
		r := p.Modem.Ranges
		v.original = v.raw == r.Before
		v.applied = rangeHash(v.raw) == r.Digest
		v.owned = v.applied
		replaced = !v.original && !v.applied
	}
	if replaced && c.trial != nil {
		v.why = c.relinquishLock()
	}
	return v
}

// Persist a definite third value before another GET can see the old target
// again. The daemon and the worker can each be the last observer.
func (c *radioTrialController) relinquishLock() string {
	pending := *c.trial
	record := *pending.Modem
	record.Displaced = true
	pending.Modem = &record
	c.deadline = time.Time{}
	if c.save(pending) != nil {
		c.loadFailed = true
		return errRadioJournal.Error()
	}
	return "检测到其他设置已替换本次目标，已停止写入。"
}

func (c *radioTrialController) lockStatus() radioLockStatus {
	if c.loadFailed || (c.notice != nil || c.trial != nil && c.trial.Modem != nil) && !c.ownsRecord() {
		return radioLockStatus{State: "conflict", Detail: errRadioJournal.Error()}
	}
	if n := c.notice; n != nil {
		if c.noticeID == "" {
			c.noticeID = radioChallenge()
		}
		detail := "已匹配本次目标并收到撤销回执。连续两次查询仅有回执，无法确认已解锁。请核对网络，未确认前请勿继续试用。"
		if n.Other {
			detail += " 其他设置也有变化。"
		}
		return radioLockStatus{State: "unconfirmed", Slot: n.Slot, Backend: "qmi", Family: n.Family, Notice: c.noticeID, Detail: detail}
	}
	p := c.trial
	if p == nil || p.Modem == nil {
		if radioRemaining(c.modem.lastUntil) > 0 && c.modem.last.State != "" {
			return c.modem.last
		}
		return radioLockStatus{State: "idle"}
	}
	if c.token == "" {
		c.token = radioChallenge()
	}
	backend, family := p.Modem.kind()
	v := radioLockStatus{State: "recovering", Slot: p.Slot, Token: c.token, Backend: backend, Family: family, Detail: c.modem.detail}
	v.ReceiptOnly = p.Modem.QMI != nil && p.Modem.QMI.AckTrial71
	if c.canFinishExternal() {
		v.ExternalReview = c.modem.externalReview
		v.CanRecheckExternal = v.ExternalReview == ""
	}
	if left := radioRemaining(c.deadline); left > 0 {
		v.State = "trial"
		v.Seconds = int((left + time.Second - 1) / time.Second)
		v.CanExtend = !v.ReceiptOnly && !c.modem.extended && c.modem.downSince.IsZero()
		v.ServiceMatch = c.modem.serviceMatch
		if v.ServiceMatch {
			v.Detail = "已读回目标，试用开始时服务小区参数相符。"
			if v.ReceiptOnly {
				v.Detail += " 撤销后可能只有回执，无法确认解锁。"
			}
		} else if backend == "qmi" {
			v.Detail = "开始试用时已读回策略，当前驻留未核实。"
		} else {
			v.Detail = "开始试用时已读回系统选网范围，当前驻留未核实。"
		}
		if !c.modem.downSince.IsZero() {
			v.Detail = "已检测到原上网卡断开。持续约 15 秒会提前尝试恢复，可点「刷新记录」核对。"
		}
	} else if v.Detail == "" {
		v.Detail = "有待恢复的试用，正在核对原卡。"
	}
	return v
}
func (c *radioTrialController) finishLock(state, detail string) radioLockStatus {
	v := radioLockStatus{State: state, Detail: detail, Slot: c.trial.Slot}
	v.Backend, v.Family = c.trial.Modem.kind()
	if !c.clear() {
		c.loadFailed = true
		return radioLockStatus{State: "conflict", Detail: errRadioJournal.Error()}
	}
	c.modem = modemSession{run: c.modem.run, last: v, lastUntil: time.Now().Add(time.Minute)}
	return v
}

func (c *radioTrialController) startLock(ctx context.Context, req radioLockRequest) radioLockStatus {
	o := c.modem.offer
	// A delayed request from an older sheet must not consume a fresh offer.
	if o.matches(req) {
		c.modem.offer = modemOffer{}
	}
	p, t, raw, why := o.proposal(req)
	refused := func(msg string) radioLockStatus {
		return radioLockStatus{State: "conflict", Detail: msg, Slot: req.Slot}
	}
	if why != "" {
		return refused(why)
	}
	m, why := c.modemCard(ctx, &p, false)
	if why != "" {
		return refused(why)
	}
	if !sameCards(m, o.cards) || ctx.Err() != nil || radioRemaining(o.expires) <= 0 {
		return refused("卡槽或偏好已变化，请重新核对。")
	}
	var source *qmibands.ServingCell
	if p.Modem.Current {
		if m.frame.active != p.Slot || m.frame.slots[p.Slot-1].link != "UP" {
			return refused(servingChanged)
		}
		source, t, why = c.confirmServing(ctx, o, req)
		if why != "" {
			return refused(why)
		}
	}
	deadline := time.Now().Add(radioTrialDuration)
	p.HadData = m.frame.active == p.Slot && m.frame.slots[p.Slot-1].link == "UP"
	p.WatchUntil = deadline.UnixMilli()
	if !p.validModem() || c.save(p) != nil {
		return refused(errRadioJournal.Error())
	}
	c.cards, c.last = cardSession{}, nil
	c.modem = modemSession{run: c.modem.run}
	c.deadline, c.uncertainUntil, c.token = deadline, deadline, radioChallenge()
	if ctx.Err() != nil || !c.ownsRecord() || radioRemaining(o.expires) <= 0 || p.Modem.Current && !o.sampleMatches(req) {
		return c.finishLock("conflict", "试用授权已失效，未发起写入。")
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	ack, notSent, rejected, reason := c.sendLock(ctx, &p, nil, t, raw, source)
	if rejected {
		return c.refusedLock(ctx, &p, reason)
	}
	if notSent {
		// The current value may now be identical to the requested value,
		// but it belongs to another writer. No recovery write is allowed.
		return c.finishLock("conflict", reason+" 未发起写入。")
	}
	// Some devices publish policy a little after the SET reply.
	// Retry only an unchanged baseline GET, never a SET or a mismatch.
	for i := 0; ack && i < 2 && waitLockReadback(ctx); i++ {
		after, detail := c.modemCard(ctx, &p, true)
		if detail != "" || !sameCards(m, after) {
			reason = detail
			break
		}
		checkedAt := time.Now()
		v := c.observeLock(ctx, &p, after)
		if !v.applied {
			reason = v.why
			if v.original && !v.other && !v.emptyNR {
				continue
			}
			break
		}
		if source != nil {
			o.profile = v.snapshot
			live, why := c.readServing(ctx, o)
			if why != "" || live.Basis != source.Basis || *live.Target != *source.Target {
				reason = "已读回目标，但服务小区复核未通过。"
				break
			}
			c.modem.serviceMatch = true
		}
		if ctx.Err() != nil || radioRemaining(deadline) <= 0 || !c.ownsRecord() {
			break
		}
		c.uncertainUntil = time.Time{}
		c.nextInspect = checkedAt.Add(5 * time.Second)
		if p.HadData && after.frame.slots[p.Slot-1].link == "DOWN" {
			c.modem.downSince = checkedAt
		}
		return c.lockStatus()
	}
	if reason == "" {
		reason = "未完整读回试用策略。"
	}
	// User navigated away, the worker was killed, or the response did not
	// verify. Restore outside the request's cancellation scope.
	v := c.restoreLock(false)
	v.Detail = reason + " " + v.Detail
	if c.trial == nil && !c.loadFailed {
		// A backgrounded WebView may miss the original refusal. Keep
		// both the reason and the independent restoration result.
		c.modem.last = v
	}
	return v
}

// A negative NAS reply or a false HAL callback never confers ownership.
// Retire first so a restart during the read-only check cannot authorize
// a CLEAR against another tool's identical change.
func (c *radioTrialController) refusedLock(ctx context.Context, p *radioPending, reason string) radioLockStatus {
	msg := "系统或基带拒绝试用。"
	if p.Modem.QMI != nil {
		msg += reason
	}
	result := c.finishLock("conflict", msg+"未执行撤销。")
	if c.loadFailed {
		return result
	}
	verification := " 原设置未能完整核实，请检查网络。"
	for i := 0; i < 2 && waitLockReadback(ctx); i++ {
		m, why := c.modemCard(ctx, p, true)
		if why != "" || !m.frame.peerOK(p) || radioComparable(m.frame.slots[p.Slot-1].mask) != radioComparable(p.Before) {
			break
		}
		v := c.observeLock(ctx, p, m)
		if !v.original || v.other || v.emptyNR {
			if v.why == "" {
				verification = " 当前配置有变化，未覆盖其他设置。"
			}
			break
		}
		if i == 1 {
			verification = " 两次读回与试用前一致。"
			if p.Modem.QMI != nil && p.Modem.QMI.AckTrial71 {
				verification = " 仍仅收到回执，无法确认锁状态。"
			}
		}
	}
	result.Detail += verification
	c.modem.last = result
	return result
}

func (c *radioTrialController) extendLock(ctx context.Context) radioLockStatus {
	p := c.trial
	if v := c.lockStatus(); !v.CanExtend {
		return v
	}
	m, why := c.modemCard(ctx, p, false)
	if why != "" || (p.HadData && m.frame.slots[p.Slot-1].link != "UP") ||
		!c.observeLock(ctx, p, m).applied || radioRemaining(c.deadline) <= 0 || ctx.Err() != nil || !c.ownsRecord() {
		return c.restoreLock(false)
	}
	// Extend the in-memory deadline once. Never issue another SET or retain
	// a lock across a service restart, OTA or reboot.
	c.modem.extended = true
	c.deadline = time.Now().Add(30 * time.Minute)
	c.token = radioChallenge()
	return c.lockStatus()
}

// Recovery can run out of verifiable actions if a SET or CLEAR reply
// was lost and this modem returns bare receipts indefinitely. Only an
// independent local confirmation may retire this record. This operation
// cannot send, authorize or report an unlock.
const modemRecheckLimit = 6

func (c *radioTrialController) canFinishExternal() bool {
	p := c.trial
	return p != nil && p.Modem != nil && p.Modem.QMI != nil && p.Modem.QMI.AckTrial71 &&
		!p.Modem.ClearAck && !p.Modem.Displaced && c.deadline.IsZero() &&
		radioRemaining(c.uncertainUntil) <= 0 && (c.modem.rechecks >= modemRecheckLimit || p.Attempts >= cardAutoRestores)
}

// 仅回执试用开始于当前活动卡。停止恢复需要两次确认它仍在用，默认卡可为另一张。
// 这里额外检查角色连续性，普通恢复仍按原订阅和基带路由执行。
func (p *radioPending) externalCardsMatch(first, next cardMap) bool {
	return sameCards(first, next) && first.frame.active == p.Slot && next.frame.active == p.Slot &&
		first.frame.preferred == next.frame.preferred && next.frame.peerOK(p) &&
		radioComparable(next.frame.slots[p.Slot-1].mask) == radioComparable(p.Before)
}

func (c *radioTrialController) offerExternalReview(m cardMap) radioLockStatus {
	c.modem.externalDefault = m.frame.preferred
	c.modem.externalReview = radioChallenge()
	c.modem.detail = "自动核对已结束。基带仍仅有回执，未能证实解除。请先通过独立的厂商工具核对。 已保留恢复记录。"
	return c.lockStatus()
}

// A call or a lost GET can interrupt confirmation after the last
// scheduled check. Explicit recheck must be read-only, unlike restore.
// Require a fresh click and two more reads to actually retire the record.
func (c *radioTrialController) reviewExternal(ctx context.Context, finish bool) radioLockStatus {
	c.modem.externalReview = ""
	p := c.trial
	interrupted := func() radioLockStatus {
		c.modem.detail = "未能连续核实原卡、上网卡与策略，保留恢复记录。请在本机核对后再试。"
		return c.lockStatus()
	}
	if !c.canFinishExternal() || !c.ownsRecord() {
		return interrupted()
	}
	var first cardMap
	for i := 0; i < 2; i++ {
		if i > 0 && !waitLockReadback(ctx) {
			return interrupted()
		}
		m, why := c.modemCard(ctx, p, false)
		if why != "" {
			return interrupted()
		}
		v := c.observeLock(ctx, p, m)
		if v.why != "" || v.snapshot == nil || !p.Modem.QMI.Base.Same(*v.snapshot) ||
			!v.original || v.emptyNR || ctx.Err() != nil {
			return interrupted()
		}
		if i == 0 {
			first = m
		} else if !p.externalCardsMatch(first, m) || finish && m.frame.preferred != c.modem.externalDefault {
			return interrupted()
		}
	}
	if !finish {
		return c.offerExternalReview(first)
	}
	return c.finishLock("ended_external", "已按你的核对结果停止本次恢复。未下发指令，HNC 无法确认已解锁。")
}

func (c *radioTrialController) restoreLock(manual bool) radioLockStatus {
	c.modem.externalReview = ""
	c.deadline = time.Time{}
	p := c.trial
	if p == nil || p.Modem == nil || c.loadFailed || !c.ownsRecord() {
		c.loadFailed = true
		return radioLockStatus{State: "conflict", Detail: errRadioJournal.Error()}
	}
	if p.Modem.Displaced {
		return c.finishLock("conflict", "本次目标曾被其他设置替换。已停止试用，未再改动网络，请核对当前策略。")
	}
	defer func() {
		if manual && c.trial != nil && !c.loadFailed && c.modem.externalReview == "" {
			select {
			case c.wake <- struct{}{}:
			default:
			}
		}
	}()
	pause := func(msg string) radioLockStatus {
		c.modem.detail = msg + " 已保留恢复记录。"
		return c.lockStatus()
	}
	ctx, cancel := context.WithTimeout(context.Background(), modemRecoveryBudget)
	defer cancel()
	m, msg := c.modemCard(ctx, p, true)
	if msg != "" {
		return pause(msg)
	}
	v := c.observeLock(ctx, p, m)
	if v.why != "" {
		return pause(v.why)
	}
	if v.owned {
		if !manual && p.Attempts >= cardAutoRestores {
			return pause("恢复尚未核实，请在本机检查卡槽后手动重试。")
		}
		q := *p
		saved := *p.Modem
		saved.ClearAck = false
		q.Modem = &saved
		q.WatchUntil = 0
		q.Attempts = min(cardAutoRestores, p.Attempts+1)
		if err := c.save(q); err != nil {
			return pause(errRadioJournal.Error())
		}
		c.uncertainUntil = time.Time{}
		// Even an ACK timeout may mean that the write took effect.
		ack, _, _, why := c.sendLock(ctx, &q, &v, nil, "", nil)
		if v.replaced {
			return pause(c.relinquishLock())
		}
		if ack && q.Modem.QMI != nil && q.Modem.QMI.AckTrial71 {
			// Do not mutate the already published record through a pointer.
			proof := *q.Modem
			proof.ClearAck = true
			q.Modem = &proof
			if c.save(q) != nil {
				return pause(errRadioJournal.Error())
			}
		}
		p = c.trial
		if !waitLockReadback(ctx) {
			return pause("还原请求超时。")
		}
		m, msg = c.modemCard(ctx, &q, true)
		if msg != "" {
			return pause(msg)
		}
		v = c.observeLock(ctx, &q, m)
		if v.why != "" {
			return pause(v.why)
		}
		if !v.original {
			if why == "" {
				why = "暂未读回原设置。"
			}
			return pause(why)
		}
	} else if v.original {
		// A terminated process can leave an earlier asynchronous SET in
		// flight. Do not retire the recovery record on a stale first GET.
		if radioRemaining(c.uncertainUntil) > 0 {
			return pause("暂时读到原值，正在检查迟到的系统变更。")
		}
	} else {
		return pause("当前策略和试用目标不符，未覆盖其他设置。")
	}
	// Finish only after a second independent read on the original
	// route. A stale first GET must not retire a pending recovery.
	if !waitLockReadback(ctx) {
		return pause("等待第二次读回超时。")
	}
	again, msg := c.modemCard(ctx, p, true)
	if msg != "" {
		return pause(msg)
	}
	w := c.observeLock(ctx, p, again)
	if w.why != "" {
		return pause(w.why)
	}
	if !w.original || v.emptyNR != w.emptyNR {
		return pause("两次读回不一致，请稍后核对。")
	}
	if q := p.Modem.QMI; q != nil && q.AckTrial71 && !v.emptyNR {
		if !p.Modem.ClearAck {
			if c.canFinishExternal() && p.externalCardsMatch(m, again) &&
				q.Base.Same(*v.snapshot) && q.Base.Same(*w.snapshot) {
				return c.offerExternalReview(again)
			}
			return pause("5G 查询仅有回执，未核实本次目标和撤销回执。不会盲目解锁，请核对网络及原有设置。")
		}
		return c.retainWithdrawal(v.other || w.other || !sameCards(m, again) || !again.frame.peerOK(p) ||
			radioComparable(again.frame.slots[p.Slot-1].mask) != radioComparable(p.Before))
	}
	if v.other || w.other || !m.frame.peerOK(p) || !again.frame.peerOK(p) ||
		radioComparable(m.frame.slots[p.Slot-1].mask) != radioComparable(p.Before) ||
		radioComparable(again.frame.slots[p.Slot-1].mask) != radioComparable(p.Before) {
		return c.finishLock("conflict", "试用字段已恢复，其他设置与试用前不同，未向另一张卡写入。")
	}
	if v.emptyNR {
		return c.finishLock("restored", "两次读回明确空锁状态。")
	}
	return c.finishLock("restored", "两次读回所选卡原始策略。")
}

// Reuse the USER trial loop. No polling or extra process when idle. Avoid
// opening a QRTR client on each tick. A confirmed link loss, stale route or
// the deadline triggers a bounded read/compare/restore on the original card.
func (c *radioTrialController) monitorLock() time.Duration {
	// 自动恢复已结束。排队的唤醒或计时器不能轮换刚交给页面的核对凭据。
	// 机主提交时仍需重新核对原卡及策略。
	if c.modem.externalReview != "" && c.canFinishExternal() {
		return 0
	}
	p := c.trial
	if left := radioRemaining(c.deadline); left > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		m, msg := c.modemCard(ctx, p, true)
		cancel()
		if msg == "" && c.ownsRecord() {
			f := m.frame
			if p.HadData && f.slots[p.Slot-1].link == "DOWN" {
				if c.modem.downSince.IsZero() {
					c.modem.downSince = time.Now()
				}
			} else {
				c.modem.downSince = time.Time{}
			}
			if f.peerOK(p) && radioComparable(f.slots[p.Slot-1].mask) == radioComparable(p.Before) &&
				(c.modem.downSince.IsZero() || radioRemaining(c.modem.downSince.Add(15*time.Second)) > 0) {
				period := 5 * time.Second
				if c.modem.extended && c.modem.downSince.IsZero() {
					period = 15 * time.Second
				}
				if left = radioRemaining(c.deadline); left > 0 {
					return min(left, period)
				}
			}
		}
	}
	c.restoreLock(false)
	if c.trial == nil || c.loadFailed {
		return 0
	}
	if c.trial.Modem.Displaced {
		return 5 * time.Second
	}
	if left := radioRemaining(c.uncertainUntil); left > 0 {
		return min(left, 5*time.Second)
	}
	if c.modem.blocked && c.modem.rechecks >= modemRecheckLimit && c.trial.Attempts < cardAutoRestores {
		// A long call or first unlock can legitimately outlast the quick
		// recovery window. Check the Android guard only, no modem polling.
		return 5 * time.Minute
	}
	if c.trial.Attempts >= cardAutoRestores || c.modem.rechecks >= modemRecheckLimit {
		return 0
	}
	c.modem.rechecks++
	return 5 * time.Second << min(c.modem.rechecks-1, 4)
}
