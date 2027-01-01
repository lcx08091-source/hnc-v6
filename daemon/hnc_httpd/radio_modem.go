package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"hnc_httpd/internal/qmibands"
)

// One user-controlled trial at a time, sharing the durable USER journal,
// timer, maintenance handoff and busy gate. Never mix the two backends in
// one operation or follow a failed write with a write through a second path.
type modemRecord struct {
	Current bool `json:"current,omitzero"`
	// Only populated after the worker matched the target again and
	// acknowledged the withdrawal. A new GET is still mandatory.
	ClearAck bool `json:"clear_ack,omitzero"`
	// A definite third value ends ownership even after service restart.
	Displaced bool                  `json:"displaced,omitzero"`
	QMI       *qmibands.ControlPlan `json:"qmi,omitempty"`
	Ranges    *rangePlan            `json:"ranges,omitempty"`
}
type modemOffer struct {
	token       string
	expires     time.Time
	slot        int
	cards       cardMap
	client      int
	profile     *qmibands.ControlSnapshot
	measurement *servingGrant
	canMeasure  bool
	ranges      string
}
type modemSession struct {
	run                           modemWorker
	extended                      bool
	serviceMatch                  bool
	blocked                       bool
	rechecks                      int
	externalReview                string // transient, only after exhausted and inconclusive recovery
	externalDefault               int    // 凭据签发时的默认数据卡，活动卡由当前小区试用记录绑定
	offer                         modemOffer
	nextProbe, nextRanges, nextRF time.Time
	last                          radioLockStatus
	lastUntil                     time.Time
	downSince                     time.Time
	detail                        string
}

func (p *radioPending) validModem() bool {
	m := p.Modem
	if m == nil || (m.QMI == nil) == (m.Ranges == nil) || p.Target != 0 || p.Bridge || p.RestoreAttempted ||
		p.Slot < 1 || p.Slot > 2 || !validCardBinding(p.ID) || p.ID == p.Peer || !validCardMask(p.Before) ||
		p.Attempts < 0 || p.Attempts > cardAutoRestores || (p.Attempts == 0) != (p.WatchUntil > 0) || p.WatchUntil < 0 ||
		(p.Peer == "" && p.PeerBefore != 0) || (p.Peer != "" && (!validCardBinding(p.Peer) || !validCardMask(p.PeerBefore))) {
		return false
	}
	if q := m.QMI; q != nil {
		if !q.Valid() || !permitsFamily(p.Before, q.Family) || q.Base.UIM[q.Client-1] != p.Slot {
			return false
		}
		if m.Current && (!p.HadData || q.Family != "lte_pci" && q.Family != "nr_pci" && q.Family != "nr_channel") ||
			q.AckTrial71 && !m.Current || m.ClearAck && (!q.AckTrial71 || p.Attempts == 0) {
			return false
		}
		expectedPeer := 0
		if p.Peer != "" {
			expectedPeer = 3 - p.Slot
		}
		return q.Base.UIM[2-q.Client] == expectedPeer
	}
	return !m.Current && !m.ClearAck && m.Ranges.valid(p.Before)
}

func (m *modemRecord) kind() (string, string) {
	if m.QMI != nil {
		return "qmi", m.QMI.Family
	}
	return "android", m.Ranges.Family
}
func permitsFamily(mask int, family string) bool {
	if family == "lte" || family == "lte_pci" || family == "lte_channel" {
		return radioComparable(mask)&radioLTE != 0
	}
	return mask&radioNR != 0 && (family != "nsa" || radioComparable(mask)&radioLTE != 0)
}

func modemProblem(state qmibands.State) string {
	switch state {
	case qmibands.Denied:
		return "系统拒绝访问基带。"
	case qmibands.Busy:
		return "基带客户端已满，请关闭其他调网工具后再试。"
	case qmibands.Ambiguous:
		return "卡槽、基带路由或策略发生变化，无法确认目标。"
	case qmibands.Missing:
		return "未取得完整的高通频段和订阅接口。"
	case qmibands.Invalid:
		return "基带返回格式无法完整核对。"
	case qmibands.Timeout:
		return "基带响应超时。"
	default:
		return "未取得可核对的基带响应。"
	}
}

// UIM GW indexes the logical card table in qcril. A swapped physical map
// cannot safely be applied a second time. Until such routing is verified,
// serve USER and HAL only on non-identity topologies. Never infer a client
// from the active/default role, a band match, or the printed card number.
func routedClient(m cardMap, s *qmibands.ControlSnapshot, slot int) int {
	if slot < 1 || slot > 2 || s == nil || !s.Valid() || !m.frame.ready() {
		return 0
	}
	client := 0
	for i, v := range m.frame.slots {
		if v.binding == "" {
			if m.physical[i] != 0 {
				return 0
			}
		} else if m.physical[i] != i+1 {
			return 0
		}
		matched := false
		for k, candidate := range s.UIM {
			if candidate != i+1 {
				continue
			}
			if v.binding == "" || matched {
				return 0
			}
			matched = true
			if slot == i+1 {
				client = k + 1
			}
		}
		if matched != (v.binding != "") {
			return 0
		}
	}
	if s.DDS > 0 {
		actual := s.UIM[s.DDS-1]
		expected := m.frame.preferred
		if s.Temporary || expected == 0 {
			expected = m.frame.active
		}
		// Missing switch type cannot prove a permanent DDS. Check it
		// against either known role, never relax a typed disagreement.
		if expected != 0 && actual != expected && !(s.Untyped && actual == m.frame.active) {
			return 0
		}
	}
	return client
}

func (c *radioTrialController) lockCards(ctx context.Context, qmi, recovery bool) (cardMap, string) {
	if c.bridge == nil {
		return cardMap{}, "当前系统没有按卡电话服务。"
	}
	op := "READ"
	if recovery {
		op = "CHECK"
	}
	if qmi {
		op = "MAP"
		if recovery {
			op = "RECOVER_MAP"
		}
	}
	raw := c.bridge(ctx, op)
	var m cardMap
	var ok bool
	if qmi {
		m, ok = parseCardMap(raw)
	} else {
		m.frame, ok = parseCardFrame(raw)
	}
	if raw == "LEGACY" {
		return cardMap{}, "此版本仅能核对首选网络模式，不能按卡试用。"
	}
	if !ok || ctx.Err() != nil {
		if raw == "LOCKED" || raw == "CALL" {
			m.frame.guard = raw
		}
		return m, cardReason(raw)
	}
	// The system selection API restores one checked subscription. A
	// missing USER preference on the peer cannot change this route.
	if !m.frame.ready() && !(recovery && !qmi && m.frame.guard == "OK") {
		return m, cardReason(m.frame.guard)
	}
	return m, ""
}

func (c *radioTrialController) modemCard(ctx context.Context, p *radioPending, recovery bool) (cardMap, string) {
	m, why := c.lockCards(ctx, p.Modem.QMI != nil, recovery)
	c.modem.blocked = m.frame.guard == "LOCKED" || m.frame.guard == "CALL"
	if why != "" {
		return cardMap{}, why
	}
	// Roles can legitimately differ, but a new disagreement with a
	// positively identified DDS invalidates the offer before dispatch.
	if q := p.Modem.QMI; q != nil && !recovery && routedClient(m, &q.Base, p.Slot) != q.Client {
		return cardMap{}, "数据卡角色与基带订阅不一致，请稍后重新核对。"
	}
	selected, peer := m.frame.slots[p.Slot-1], m.frame.slots[2-p.Slot]
	if selected.binding != p.ID || !recovery && (radioComparable(selected.mask) != radioComparable(p.Before) || !m.frame.peerOK(p)) ||
		p.Modem.QMI != nil && (peer.binding != p.Peer || routedClientTopology(m, p.Modem.QMI.Base.UIM, p.Slot) != p.Modem.QMI.Client) {
		return cardMap{}, "原卡、订阅路由或偏好发生变化，未向其他卡写入。"
	}
	return m, ""
}

// A data role may legitimately change during a trial. The restore
// decision instead compares the original identities and stable GW route.
// Current DDS, if supplied, is cross-checked against the fresh Android read.
func routedClientTopology(m cardMap, gw [2]int, slot int) int {
	for i, v := range m.physical {
		if v != 0 && v != i+1 {
			return 0
		}
	}
	for i, v := range gw {
		if v == slot {
			return i + 1
		}
	}
	return 0
}

func sameCards(a, b cardMap) bool {
	if !a.frame.ready() || !b.frame.ready() || a.physical != b.physical {
		return false
	}
	for i, s := range a.frame.slots {
		v := b.frame.slots[i]
		if v.binding != s.binding || v.issue != s.issue || radioComparable(v.mask) != radioComparable(s.mask) {
			return false
		}
	}
	return true
}
func (c *radioTrialController) getControl(ctx context.Context) (*qmibands.ControlSnapshot, string) {
	if c.modem.run == nil {
		return nil, "当前设备没有可用的基带助手。"
	}
	v := c.modem.run(ctx, qmibands.ControlJob{Op: "probe"})
	if !v.Valid() || v.Sent || v.RF != nil || v.Serving != nil || ctx.Err() != nil || v.State != qmibands.Observed {
		return nil, modemProblem(v.State)
	}
	return v.Snapshot, ""
}

func (c *radioTrialController) probeLock(ctx context.Context, req radioLockRequest) radioLockStatus {
	c.modem.offer = modemOffer{}
	c.modem.last = radioLockStatus{}
	backend := req.Backend
	qmi := backend == "qmi"
	ret := radioLockStatus{State: "unavailable", Slot: req.Slot, Backend: backend}
	fail := func(msg string) radioLockStatus { ret.Detail = msg; return ret }
	if qmi {
		if c.run == nil || radioPlatform(ctx, c.run) != "qualcomm" {
			return fail("未确认高通平台，可单独核对系统选网范围。")
		}
		mode, err := c.run(ctx, "getprop", "persist.radio.multisim.config")
		if err != nil || !knownModemMode(mode) {
			return fail("当前多卡模式无法安全绑定高通订阅。")
		}
	}
	m, why := c.lockCards(ctx, qmi, false)
	if why != "" {
		return fail(why)
	}
	selected := m.frame.slots[req.Slot-1]
	if selected.binding == "" {
		return fail("所选卡槽没有可操作的订阅。")
	}
	offer := modemOffer{slot: req.Slot, cards: m}
	if qmi {
		snapshot, msg := c.getControl(ctx)
		if msg != "" {
			return fail(msg)
		}
		offer.profile = snapshot
		offer.client = routedClient(m, snapshot, req.Slot)
		if offer.client == 0 {
			return fail("Android 卡槽与高通订阅未能交叉核对。请勿切卡，可单独核对系统选网范围。")
		}
		o, ok := snapshot.Options(offer.client)
		if !ok {
			return fail("缺少完整的可恢复频段偏好。")
		}
		if !permitsFamily(selected.mask, "lte") {
			o.BandLTE, o.LTECell, o.BandNSA = false, false, false
		}
		if !permitsFamily(selected.mask, "sa") {
			o.BandSA, o.BandNSA, o.NRCell = false, false, false
		}
		targets := snapshot.CellOptions(o)
		o.LTECell = len(targets.LTE) != 0
		o.NRCell = len(targets.NR) != 0
		ret.Options = &o
		ret.Targets = &targets
		if m.frame.active == req.Slot && selected.link == "UP" {
			ret.ReceiptOnly = permitsFamily(selected.mask, "nr_pci") && snapshot.CanTryReceiptNR(offer.client)
			ret.CanMeasure = o.LTECell || o.NRCell || ret.ReceiptOnly
			offer.canMeasure = ret.CanMeasure
		}
		if !ret.CanMeasure && !o.BandLTE && !o.BandSA && !o.BandNSA && !o.LTECell && !o.NRCell {
			if o.LTEState == "occupied" || o.NRState == "occupied" {
				return fail("检测到已有小区限制，HNC 不会覆盖或清除。")
			}
			return fail("当前偏好或锁状态不支持可恢复的试用。")
		}
		ret.Detail = "已核对卡槽与高通订阅。只可缩小当前启用的范围。"
	} else {
		raw, msg := c.getRanges(ctx, req.Slot, selected.binding, false)
		if msg != "" {
			return fail(msg)
		}
		rows, ok := parseRanges(raw, true)
		if !ok {
			return fail("已有信道限制或选网列表不完整，未覆盖。")
		}
		if c.run != nil && radioPlatform(ctx, c.run) == "qualcomm" {
			if risk := rows.qualcommReplayRisk(selected.mask); risk != "" {
				return fail(risk)
			}
		}
		o := rows.options(selected.mask)
		if len(o.LTE)+len(o.NR) == 0 {
			return fail("系统未报告可用的 LTE 或 NR 选网范围。")
		}
		targets := qmibands.DownlinkOptions(o.LTE, o.NR)
		if len(o.LTE) < 2 && len(o.NR) < 2 && len(targets.LTE)+len(targets.NR) == 0 {
			return fail("当前系统选网范围没有可缩小的频段或可核对的主载波频点。")
		}
		offer.ranges = raw
		ret.Ranges = &o
		ret.Targets = &targets
		ret.Detail = "系统选网范围用于后台搜索，无法锁定 PCI 或保证实际驻留。"
	}
	if ctx.Err() != nil {
		return fail("核对超时，请重新读取。")
	}
	offer.expires = time.Now().Add(2 * time.Minute)
	offer.token = radioChallenge()
	c.modem.offer = offer
	ret.State, ret.Token, ret.CanReadRF = "ready", offer.token, qmi
	return ret
}

func (r radioLockRequest) cellTarget() (*qmibands.CellInput, bool) {
	if !r.hasCell() {
		return nil, true
	}
	if r.Band == nil || r.Channel == nil || r.Bands != nil {
		return nil, false
	}
	t := &qmibands.CellInput{Band: *r.Band, Channel: *r.Channel, PCI: -1, SCS: -1}
	if r.PCI != nil {
		if *r.PCI < 0 {
			return nil, false
		}
		t.PCI = *r.PCI
	}
	switch r.Family {
	case "lte_pci":
		return t, r.PCI != nil && r.SCS == nil
	case "nr_channel", "nr_pci":
		if r.SCS == nil || (r.Family == "nr_pci") != (r.PCI != nil) {
			return nil, false
		}
		n, ok := qmibands.SSBCode(*r.SCS)
		t.SCS = n
		return t, ok
	default:
		return nil, false
	}
}

func (o modemOffer) matches(req radioLockRequest) bool {
	return o.token != "" && req.Token == o.token && radioRemaining(o.expires) > 0 && req.Slot == o.slot
}

func (o modemOffer) proposal(req radioLockRequest) (radioPending, *qmibands.CellInput, string, string) {
	var p radioPending
	if !o.matches(req) {
		return p, nil, "", "选择已过期，请重新核对目标卡。"
	}
	f := o.cards.frame
	sel, peer := f.slots[o.slot-1], f.slots[2-o.slot]
	p = radioPending{Slot: o.slot, ID: sel.binding, Peer: peer.binding, Before: sel.mask, PeerBefore: peer.mask, Modem: &modemRecord{}}
	if req.Sample != "" {
		if !o.sampleMatches(req) {
			return p, nil, "", "小区样本已过期，请重新读取。"
		}
		plan := o.measurement.plan(req.Family)
		if plan == nil || !permitsFamily(sel.mask, req.Family) {
			return p, nil, "", "当前小区与所选试用方式不匹配。"
		}
		if req.Op == "apply" && (req.AcceptUnknown != nil && *req.AcceptUnknown) != plan.AckTrial71 {
			return p, nil, "", "请核对原锁状态，确认风险后再试用。"
		}
		p.Modem.QMI, p.Modem.Current = plan, true
		return p, nil, "", ""
	}
	if o.profile == nil {
		plan, target, ok := rangeTarget(o.ranges, sel.mask, req)
		if !ok {
			return p, nil, "", "请检查所选频段及对应下行信道。"
		}
		p.Modem.Ranges = &plan
		return p, nil, target, ""
	}
	t, ok := req.cellTarget()
	if !ok || !permitsFamily(sel.mask, req.Family) {
		return p, nil, "", "制式或目标参数不匹配。"
	}
	plan, e := o.profile.Plan(o.client, req.Family, req.Bands, t)
	if e != nil {
		detail := "请选择原有频段的非空子集，至少去掉一个频段。"
		if strings.HasPrefix(req.Family, "nr_") {
			detail = "请检查 5G 频段、SSB 频点和子载波间隔是否匹配。载波中心频点不能替代 SSB 频点。"
		}
		if req.Family == "lte_pci" {
			detail = "请检查 4G 频段与下行 EARFCN 是否匹配，PCI 应为 0–503。"
			if e == qmibands.ErrLTEReadback {
				detail = "本机只能读回 16 位频点，无法区分这个值和其他高频点。请更换频点或只选频段。"
			}
		}
		return p, nil, "", detail
	}
	p.Modem.QMI = &plan
	return p, t, "", ""
}

func (c *radioTrialController) sendLock(ctx context.Context, p *radioPending, restore *lockObservation, t *qmibands.CellInput, raw string, source *qmibands.ServingCell) (ack, notSent, rejected bool, detail string) {
	if q := p.Modem.QMI; q != nil {
		job := qmibands.ControlJob{Op: "apply", Plan: q, Target: t}
		if source != nil {
			job.Source74, job.Basis74 = source.Target, source.Basis
		}
		if restore != nil {
			job.Op = "restore"
			job.RestoreRoute = restore.route
		}
		v := c.modem.run(ctx, job)
		valid := v.Valid()
		if valid && v.State == qmibands.Observed && v.Sent && v.Ack {
			return true, false, false, ""
		}
		if restore != nil && valid && v.NotSent && v.Snapshot != nil {
			restore.replaced = q.Replaced(*v.Snapshot)
		}
		return false, valid && v.NotSent, valid && v.Rejected, modemProblem(v.State)
	}
	op, before, after := "RANGE_SET", p.Modem.Ranges.Before, raw
	if restore != nil {
		op, before, after = "RANGE_RESTORE", restore.raw, before
	}
	answer := c.bridge(ctx, fmt.Sprintf("%s %d %s %s %s", op, p.Slot, p.ID, before, after))
	if answer == "ACK" {
		return true, false, false, ""
	}
	if restore != nil {
		restore.replaced = answer == "NOT_SENT RANGE_REPLACED"
	}
	return false, cardNotSent(answer), answer == "REJECTED", cardReason(answer)
}
