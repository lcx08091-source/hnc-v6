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
	route                           qmibands.DataRoute
	original, applied, owned, other bool
	raw                             string // transient, for expected-state comparison inside the HAL helper
	why                             string
}

func (c *radioTrialController) observeLock(ctx context.Context, p *radioPending, m cardMap) lockObservation {
	var v lockObservation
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
		v.route = s.DataRoute
		v.original, v.applied, v.owned = q.Original(*s), q.Applied(*s), q.CanRestore(*s)
		// A legitimate data handover is not a change of radio policy.
		base := q.Base
		base.DataRoute = s.DataRoute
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
	}
	return v
}

func (c *radioTrialController) lockStatus() radioLockStatus {
	if c.loadFailed || c.trial != nil && c.trial.Modem != nil && !c.ownsRecord() {
		return radioLockStatus{State: "conflict", Detail: errRadioJournal.Error()}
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
	if left := radioRemaining(c.deadline); left > 0 {
		v.State = "trial"
		v.Seconds = int((left + time.Second - 1) / time.Second)
		v.CanExtend = !c.modem.extended && c.modem.downSince.IsZero()
		if backend == "qmi" {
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
	deadline := time.Now().Add(radioTrialDuration)
	p.HadData = m.frame.active == p.Slot && m.frame.slots[p.Slot-1].link == "UP"
	p.WatchUntil = deadline.UnixMilli()
	if !p.validModem() || c.save(p) != nil {
		return refused(errRadioJournal.Error())
	}
	c.cards, c.last = cardSession{}, nil
	c.modem = modemSession{run: c.modem.run}
	c.deadline, c.uncertainUntil, c.token = deadline, deadline, radioChallenge()
	if ctx.Err() != nil || !c.ownsRecord() || radioRemaining(o.expires) <= 0 {
		return c.finishLock("conflict", "试用授权已失效，未发起写入。")
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	ack, notSent, reason := c.sendLock(ctx, &p, nil, t, raw)
	if notSent {
		// The current value may now be identical to the requested value,
		// but it belongs to another writer. No recovery write is allowed.
		return c.finishLock("conflict", reason+" 未发起写入。")
	}
	if ack && waitLockReadback(ctx) {
		after, detail := c.modemCard(ctx, &p, true)
		if detail == "" && sameCards(m, after) {
			checkedAt := time.Now()
			v := c.observeLock(ctx, &p, after)
			if v.applied && ctx.Err() == nil && radioRemaining(deadline) > 0 && c.ownsRecord() {
				c.uncertainUntil = time.Time{}
				c.nextInspect = checkedAt.Add(5 * time.Second)
				if p.HadData && after.frame.slots[p.Slot-1].link == "DOWN" {
					c.modem.downSince = checkedAt
				}
				return c.lockStatus()
			}
			detail = v.why
		}
		reason = detail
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

func (c *radioTrialController) restoreLock(manual bool) radioLockStatus {
	c.deadline = time.Time{}
	p := c.trial
	if p == nil || p.Modem == nil || c.loadFailed || !c.ownsRecord() {
		c.loadFailed = true
		return radioLockStatus{State: "conflict", Detail: errRadioJournal.Error()}
	}
	defer func() {
		if manual && c.trial != nil && !c.loadFailed {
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
		q.WatchUntil = 0
		q.Attempts = min(cardAutoRestores, p.Attempts+1)
		if err := c.save(q); err != nil {
			return pause(errRadioJournal.Error())
		}
		c.uncertainUntil = time.Time{}
		// Even an ACK timeout may mean that the write took effect.
		_, _, why := c.sendLock(ctx, &q, &v, nil, "")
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
	if v.other || !m.frame.peerOK(p) || radioComparable(m.frame.slots[p.Slot-1].mask) != radioComparable(p.Before) {
		return c.finishLock("conflict", "试用字段已恢复，其他设置与试用前不同，未向另一张卡写入。")
	}
	return c.finishLock("restored", "已读回所选卡原始策略。")
}

// Reuse the USER trial loop. No polling or extra process when idle. Avoid
// opening a QRTR client on each tick. A confirmed link loss, stale route or
// the deadline triggers a bounded read/compare/restore on the original card.
func (c *radioTrialController) monitorLock() time.Duration {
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
	if left := radioRemaining(c.uncertainUntil); left > 0 {
		return min(left, 5*time.Second)
	}
	if c.modem.blocked && c.modem.rechecks >= 6 && c.trial.Attempts < cardAutoRestores {
		// A long call or first unlock can legitimately outlast the quick
		// recovery window. Check the Android guard only, no modem polling.
		return 5 * time.Minute
	}
	if c.trial.Attempts >= cardAutoRestores || c.modem.rechecks >= 6 {
		return 0
	}
	c.modem.rechecks++
	return 5 * time.Second << min(c.modem.rechecks-1, 4)
}
