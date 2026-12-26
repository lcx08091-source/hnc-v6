package main

import (
	"context"
	"strings"
	"time"

	"hnc_httpd/internal/qmibands"
)

// Keep only the same irreversible comparison keys as a normal lock plan.
// A channel-only request must also match the original serving PCI before
// dispatch. Neither that PCI nor the channel goes into the API or journal.
type servingGrant struct {
	sample, basis string
	until         time.Time
	cell, channel *qmibands.ControlPlan
}

func (g *servingGrant) plan(family string) *qmibands.ControlPlan {
	if g.cell.Family == family {
		return g.cell
	}
	if g.channel != nil && g.channel.Family == family {
		return g.channel
	}
	return nil
}

func (o modemOffer) sampleMatches(req radioLockRequest) bool {
	g := o.measurement
	return o.canMeasure && o.matches(req) && g != nil && g.sample == req.Sample && radioRemaining(g.until) > 0
}

func (c *radioTrialController) servingMap(ctx context.Context) (cardMap, string, string) {
	if c.bridge == nil || ctx.Err() != nil {
		return cardMap{}, "", "未能核对电话服务。"
	}
	line := c.bridge(ctx, "SERVING_MAP")
	switch line {
	case "LOCATION_OFF":
		return cardMap{}, "", "读取服务小区需要开启系统定位。可继续使用频段试用。"
	case "DENIED":
		return cardMap{}, "", "未取得定位权限或未核实通话状态，已跳过小区读取。"
	}
	k := strings.LastIndexByte(line, ' ')
	if k < 0 {
		return cardMap{}, "", cardReason(line)
	}
	m, ok := parseCardMap(line[:k])
	if !ok || ctx.Err() != nil {
		return cardMap{}, "", cardReason("CHANGED")
	}
	if !m.frame.ready() {
		return cardMap{}, "", cardReason(m.frame.guard)
	}
	if m.frame.active < 1 || m.frame.active > 2 || m.frame.slots[m.frame.active-1].link != "UP" {
		return cardMap{}, "", "请核对上网卡及移动数据连接。"
	}
	switch line[k+1:] {
	case "NR":
		return m, "nr", ""
	case "LTE":
		return m, "lte", ""
	case "CHANGED":
		return cardMap{}, "", cardReason("CHANGED")
	}
	return cardMap{}, "", "系统未确认上网卡的 4G 或 5G 数据制式。"
}

func servingRAT(basis string) string {
	switch basis {
	case "lte":
		return "lte"
	case "sys", "split":
		return "nr"
	}
	return ""
}

func servingProblem(why string) string {
	switch why {
	case "anchor":
		return "检测到 4G 锚点或混合载波，无法确认独立的 5G 服务小区。"
	case "domain", "registration":
		return "基带未确认移动数据已注册并接入 5G。"
	case "policy":
		return "当前服务频段与已启用的策略不符。"
	case "status":
		return "基带的服务状态无法交叉核对。"
	}
	return "未取得一致的服务小区、载波和同步参数。"
}

const servingChanged = "上网卡、策略或服务小区已变化，请重新核对。"

// Both the controller and private Android worker check the phone before
// reading location-sensitive fields. No periodic sampling, scans or
// fallback to stale observations. After a write use the verified new
// snapshot as the comparison base, never the pre-write preference.
func (c *radioTrialController) readServing(ctx context.Context, o modemOffer) (*qmibands.ServingCell, string) {
	if o.profile == nil || c.modem.run == nil {
		return nil, servingChanged
	}
	m, rat, why := c.servingMap(ctx)
	if why != "" {
		return nil, why
	}
	if m.frame.active != o.slot || !sameCards(m, o.cards) || routedClient(m, o.profile, o.slot) != o.client {
		return nil, servingChanged
	}
	q := &qmibands.RFQuery{Base: *o.profile, Client: o.client}
	v := c.modem.run(ctx, qmibands.ControlJob{Op: "serving", RF: q})
	valid := v.Valid()
	if p := c.trial; valid && v.Snapshot != nil && p != nil && p.Modem != nil && p.Modem.Current &&
		p.Modem.QMI != nil && p.Modem.QMI.Client == o.client && p.Modem.QMI.Applied(*o.profile) &&
		p.Modem.QMI.Replaced(*v.Snapshot) {
		return nil, c.relinquishLock()
	}
	if !valid || v.State != qmibands.Observed || v.Serving == nil || ctx.Err() != nil {
		return nil, modemProblem(v.State)
	}
	if !o.profile.Same(*v.Snapshot) {
		return nil, servingChanged
	}
	if v.Serving.Target == nil {
		return nil, servingProblem(v.Serving.Why)
	}
	after, now, why := c.servingMap(ctx)
	if why != "" {
		return nil, why
	}
	if now != rat || servingRAT(v.Serving.Basis) != rat || !sameCards(m, after) ||
		after.frame.active != o.slot || routedClient(after, o.profile, o.slot) != o.client {
		return nil, servingChanged
	}
	return v.Serving, ""
}

func (c *radioTrialController) measureLock(ctx context.Context, req radioLockRequest) radioLockStatus {
	o := &c.modem.offer
	expired := radioLockStatus{State: "expired", Detail: "请重新核对上网卡和可用策略。"}
	if !o.matches(req) || !o.canMeasure {
		return expired
	}
	c.modem.nextRF = time.Now().Add(3 * time.Second)
	o.measurement = nil
	v, why := c.readServing(ctx, *o)
	if !o.matches(req) {
		return expired
	}
	fail := func(detail string) radioLockStatus { return radioLockStatus{State: "unavailable", Detail: detail} }
	if why != "" {
		return fail(why)
	}
	rat := servingRAT(v.Basis)
	if !permitsFamily(o.cards.frame.slots[o.slot-1].mask, rat+"_pci") {
		return fail("所选卡的用户偏好未允许当前制式。")
	}
	g := &servingGrant{basis: v.Basis, sample: radioChallenge(), until: time.Now().Add(30 * time.Second)}
	if o.expires.Before(g.until) {
		g.until = o.expires
	}
	if rat == "nr" {
		cell, e := o.profile.PlanNR71(o.client, "nr_pci", v.Target, true)
		ch := *v.Target
		ch.PCI = -1
		channel, e2 := o.profile.PlanNR71(o.client, "nr_channel", &ch, true)
		if e != nil || e2 != nil {
			return fail("原锁状态或当前 5G 同步参数无法用于本次试用。")
		}
		g.cell, g.channel = &cell, &channel
	} else {
		cell, e := o.profile.Plan(o.client, "lte_pci", nil, v.Target)
		if e != nil {
			return fail("未确认原 4G 锁为空，或无法完整读回当前频点。")
		}
		g.cell = &cell
	}
	o.measurement = g
	detail := "已核对当前服务小区。写入前会再次核对。"
	if g.basis == "split" {
		detail = "部分服务标志有冲突，已交叉核对数据连接、5G 注册和服务小区。写入前会再次核对。"
	}
	return radioLockStatus{State: "measured", Backend: "qmi", Slot: o.slot, Sample: g.sample, RAT: rat,
		ReceiptOnly: g.cell.AckTrial71, Detail: detail, Seconds: int((radioRemaining(g.until) + time.Second - 1) / time.Second)}
}

// Reacquire at the moment of the write. A match against a channel plan
// alone would silently follow a handover to another PCI on that channel.
func (c *radioTrialController) confirmServing(ctx context.Context, o modemOffer, req radioLockRequest) (*qmibands.ServingCell, *qmibands.CellInput, string) {
	v, why := c.readServing(ctx, o)
	if why != "" {
		return nil, nil, why
	}
	if !o.sampleMatches(req) || v.Basis != o.measurement.basis {
		return nil, nil, servingChanged
	}
	var cell qmibands.ControlPlan
	var err error
	if v.Basis == "lte" {
		cell, err = o.profile.Plan(o.client, "lte_pci", nil, v.Target)
	} else {
		cell, err = o.profile.PlanNR71(o.client, "nr_pci", v.Target, req.AcceptUnknown != nil && *req.AcceptUnknown)
	}
	if err != nil || cell.Key != o.measurement.cell.Key {
		return nil, nil, servingChanged
	}
	t := *v.Target
	if req.Family == "nr_channel" {
		t.PCI = -1
	}
	return v, &t, ""
}
