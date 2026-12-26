package main

import (
	"context"
	"time"

	"hnc_httpd/internal/qmibands"
)

// RF_MAP and SERVING_MAP require location access. Never
// substitute MAP (or a cached verdict) after a denial or an old helper.
func (c *radioTrialController) rfMap(ctx context.Context) (cardMap, string) {
	if c.bridge == nil || ctx.Err() != nil {
		return cardMap{}, "暂时无法核对本机权限。"
	}
	line := c.bridge(ctx, "RF_MAP")
	switch line {
	case "LOCATION_OFF":
		return cardMap{}, "查看射频频段需要开启系统定位。仍可直接选频段。"
	case "DENIED":
		return cardMap{}, "未取得相应权限或未能核实通话状态，已跳过读取。"
	}
	m, ok := parseCardMap(line)
	if !ok || ctx.Err() != nil {
		return cardMap{}, cardReason(line)
	}
	if !m.frame.ready() {
		return cardMap{}, cardReason(m.frame.guard)
	}
	return m, ""
}

func (c *radioTrialController) rfAllowed(ctx context.Context, q *qmibands.RFQuery) bool {
	m, why := c.rfMap(ctx)
	return why == "" && routedClient(m, &q.Base, q.Base.UIM[q.Client-1]) == q.Client
}

// This is an optional snapshot. It never chooses a band, decides which
// subscriber to bind, refreshes the ticket or changes trial eligibility.
func (c *radioTrialController) observeRF(ctx context.Context, req radioLockRequest) radioLockStatus {
	o := c.modem.offer
	stale := func() radioLockStatus {
		return radioLockStatus{State: "expired", Detail: "卡槽、策略或可用时间已变化，请重新选卡。"}
	}
	fail := func(msg string) radioLockStatus {
		return radioLockStatus{State: "unavailable", Detail: msg}
	}
	if !o.matches(req) || o.profile == nil || c.modem.run == nil {
		return stale()
	}
	c.modem.nextRF = time.Now().Add(3 * time.Second)
	check := func() radioLockStatus {
		m, why := c.rfMap(ctx)
		if why != "" {
			return fail(why)
		}
		if !o.matches(req) || !sameCards(m, o.cards) || routedClient(m, o.profile, o.slot) != o.client {
			c.modem.offer = modemOffer{}
			return stale()
		}
		return radioLockStatus{}
	}
	if denied := check(); denied.State != "" {
		return denied
	}
	q := &qmibands.RFQuery{Base: *o.profile, Client: o.client}
	v := c.modem.run(ctx, qmibands.ControlJob{Op: "rf", RF: q})
	if v.State == qmibands.Ambiguous || v.Snapshot != nil && !o.profile.Same(*v.Snapshot) {
		c.modem.offer = modemOffer{}
		return stale()
	}
	if !v.Valid() || v.Serving != nil || v.RF == nil || v.State != qmibands.Observed || ctx.Err() != nil {
		if v.State == qmibands.Missing {
			return fail("本次未读到 4G 或 5G 射频频段。")
		}
		return fail(modemProblem(v.State))
	}
	if denied := check(); denied.State != "" {
		return denied
	}
	return radioLockStatus{State: "observed", Slot: o.slot, Backend: "qmi", RF: v.RF,
		Detail: "可能包含辅助载波，不能区分 5G SA 和 NSA。"}
}
