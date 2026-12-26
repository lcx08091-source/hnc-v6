package main

import (
	"context"
	"net/http"
	"time"

	"hnc_httpd/internal/qmibands"
)

// Only the local, authenticated WebUI can create an offer or consume it.
// A token always chooses the subscription and backend. The slot echoed
// by the UI is a consistency check, not authority to route a command.
type radioLockRequest struct {
	Notice        string `json:"notice,omitempty"`
	Sample        string `json:"sample,omitempty"`
	AcceptUnknown *bool  `json:"accept_unknown,omitempty"`
	Op            string `json:"op"`
	Backend       string `json:"backend,omitempty"`
	Token         string `json:"token,omitempty"`
	Slot          int    `json:"slot,omitempty"`
	Family        string `json:"family,omitempty"`
	Bands         []int  `json:"bands,omitempty"`
	Band          *int   `json:"band,omitempty"`
	Channel       *int   `json:"channel,omitempty"`
	PCI           *int   `json:"pci,omitempty"`
	SCS           *int   `json:"scs,omitempty"`
}

func (r radioLockRequest) hasCell() bool {
	return r.Band != nil || r.Channel != nil || r.PCI != nil || r.SCS != nil
}
func (r radioLockRequest) valid() bool {
	plain := r.Family == "" && r.Bands == nil && !r.hasCell() && r.Sample == "" && r.AcceptUnknown == nil
	if r.Op == "acknowledge" {
		return plain && len(r.Notice) == 32 && r.Token == "" && r.Slot == 0 && r.Backend == ""
	}
	if r.Notice != "" {
		return false
	}
	switch r.Op {
	case "state":
		return plain && r.Token == "" && r.Slot == 0 && r.Backend == ""
	case "probe":
		return plain && r.Token == "" && (r.Slot == 1 || r.Slot == 2) && (r.Backend == "" || r.Backend == "qmi" || r.Backend == "android")
	case "observe", "serving":
		return plain && r.Backend == "" && (r.Slot == 1 || r.Slot == 2) && len(r.Token) == 32
	case "apply", "review":
		if r.Slot < 1 || r.Slot > 2 || len(r.Token) != 32 || r.Backend != "" {
			return false
		}
		if r.Sample != "" {
			nr := r.Family == "nr_channel" || r.Family == "nr_pci"
			return len(r.Sample) == 32 && r.Bands == nil && !r.hasCell() && (nr || r.Family == "lte_pci") &&
				(r.AcceptUnknown == nil || nr && r.Op == "apply" && *r.AcceptUnknown)
		}
		if r.AcceptUnknown != nil {
			return false
		}
		switch r.Family {
		case "sa", "nsa", "lte", "nr":
			return len(r.Bands) > 0 && len(r.Bands) <= 512 && !r.hasCell()
		case "lte_channel", "nr_channel":
			return r.Bands == nil && r.Band != nil && r.Channel != nil && r.PCI == nil
		case "lte_pci", "nr_pci":
			return r.Bands == nil && r.Band != nil && r.Channel != nil && r.PCI != nil
		}
	case "restore", "extend", "finish_external", "recheck_external":
		return plain && r.Slot == 0 && len(r.Token) == 32 && r.Backend == ""
	}
	return false
}

type radioLockStatus struct {
	CanRecheckExternal bool                     `json:"can_recheck_external,omitempty"`
	Notice             string                   `json:"notice,omitempty"`
	ExternalReview     string                   `json:"external_review,omitempty"`
	State              string                   `json:"state"`
	Detail             string                   `json:"detail"`
	Backend            string                   `json:"backend,omitempty"`
	Slot               int                      `json:"slot,omitempty"`
	Family             string                   `json:"family,omitempty"`
	Token              string                   `json:"token,omitempty"`
	Seconds            int                      `json:"seconds,omitempty"`
	CanExtend          bool                     `json:"can_extend,omitempty"`
	Options            *qmibands.ControlOptions `json:"options,omitempty"`
	Ranges             *rangeOptions            `json:"ranges,omitempty"`
	Targets            *qmibands.TargetOptions  `json:"targets,omitempty"`
	CanMeasure         bool                     `json:"can_measure,omitempty"`
	ReceiptOnly        bool                     `json:"receipt_only,omitempty"`
	Sample             string                   `json:"sample,omitempty"`
	RAT                string                   `json:"rat,omitempty"`
	ServiceMatch       bool                     `json:"service_match,omitempty"`
	CanReadRF          bool                     `json:"can_read_rf,omitempty"`
	RF                 *qmibands.RFBands        `json:"rf,omitempty"`
}

func (s *server) apiRadioLock(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.requireMutationN(s.changeRadioLock, 4096)(w, r)
}

func (s *server) changeRadioLock(w http.ResponseWriter, r *http.Request) {
	var req radioLockRequest
	if !radioRequest(w, r, &req) {
		return
	}
	reject := func(code int, detail string) {
		writeActionResp(w, code, actionResp{Error: "radio request refused", Detail: detail})
	}
	if !req.valid() || r.URL.RawQuery != "" {
		reject(400, "请检查卡槽与试用参数。")
		return
	}
	a, c := &s.radioAPI, s.radioTrial
	if c == nil {
		reject(503, "本机蜂窝服务不可用。")
		return
	}
	busy := func(msg string) {
		writeActionResp(w, 409, actionResp{Error: "busy", Detail: msg})
	}
	if !a.preferenceMu.TryLock() {
		busy("另一项蜂窝操作未完成，请稍后核对。")
		return
	}
	defer a.preferenceMu.Unlock()
	if !a.assessmentMu.TryLock() {
		busy("正在测量，请稍后核对。")
		return
	}
	defer a.assessmentMu.Unlock()
	if !c.mu.TryLock() {
		busy("正在核对试用记录，请稍后刷新。")
		return
	}
	defer c.mu.Unlock()
	if c.stopping || r.Context().Err() != nil || s.draining.Load() || req.Op != "restore" && req.Op != "state" && s.simActive() {
		reject(409, "当前无法开始操作。")
		return
	}
	if c.loadFailed {
		reject(409, errRadioJournal.Error())
		return
	}
	if c.notice != nil && req.Op != "state" && req.Op != "acknowledge" {
		reject(409, "请先在本机核对上次 5G 撤销结果。")
		return
	}
	if c.trial != nil && c.trial.Modem == nil {
		reject(409, "请先结束 4G / 5G 偏好试用。")
		return
	}
	ctx, done := context.WithTimeout(r.Context(), 30*time.Second)
	defer done()
	var v radioLockStatus
	switch req.Op {
	case "recheck_external":
		if req.Token != c.token || c.modem.externalReview != "" || !c.canFinishExternal() {
			reject(409, "记录已变化，请刷新偏好核对。")
			return
		}
		v = c.reviewExternal(ctx, false)
	case "finish_external":
		if req.Token != c.modem.externalReview || !c.canFinishExternal() {
			reject(409, "核对条件已变化，请重新查看恢复记录。")
			return
		}
		v = c.reviewExternal(ctx, true)
	case "acknowledge":
		if c.notice == nil || c.trial != nil || req.Notice != c.noticeID {
			reject(409, "提醒已变化，请重新查看。")
			return
		}
		if !c.clear() {
			c.loadFailed = true
			reject(409, errRadioJournal.Error())
			return
		}
		c.modem.last = radioLockStatus{}
		v = radioLockStatus{State: "idle", Detail: "已关闭本机提醒。未下发命令，关闭提醒无法证明已解锁。"}
	case "state":
		v = c.lockStatus()
	case "probe":
		if c.trial != nil {
			v = c.lockStatus()
			break
		}
		if req.Backend == "" {
			req.Backend = "android"
			if c.run != nil && radioPlatform(ctx, c.run) == "qualcomm" {
				req.Backend = "qmi"
			}
		}
		next := &c.modem.nextProbe
		if req.Backend == "android" {
			next = &c.modem.nextRanges
		}
		if radioRemaining(*next) > 0 {
			reject(429, "请稍后再核对。")
			return
		}
		*next = time.Now().Add(3 * time.Second)
		v = c.probeLock(ctx, req)
	case "observe", "serving":
		if c.trial != nil {
			reject(409, "请先恢复当前试用。")
			return
		}
		if radioRemaining(c.modem.nextRF) > 0 {
			reject(429, "请稍后再查看。")
			return
		}
		if req.Op == "serving" {
			v = c.measureLock(ctx, req)
		} else {
			v = c.observeRF(ctx, req)
		}
	case "apply", "review":
		if c.trial != nil {
			reject(409, "已有试用，请先恢复原设置。")
			return
		}
		if req.Op == "review" {
			// Validate the existing in-memory offer only. No new token,
			// journal, phone reads, writes or extension of its lifetime.
			o := c.modem.offer
			if !o.matches(req) {
				v = radioLockStatus{State: "expired", Detail: "选择已过期，请重新核对目标卡。"}
			} else if req.Sample != "" && !o.sampleMatches(req) {
				v = radioLockStatus{State: "expired", Detail: "小区样本已过期，请重新读取。"}
			} else if _, _, _, why := o.proposal(req); why != "" {
				v = radioLockStatus{State: "invalid", Detail: why}
			} else {
				v = radioLockStatus{State: "reviewed", Detail: "已核对输入，尚未试用。", Slot: req.Slot, Family: req.Family}
			}
			break
		}
		v = c.startLock(ctx, req)
	case "extend", "restore":
		if c.trial == nil || c.token == "" || c.token != req.Token {
			reject(409, "试用状态已变化，请刷新。")
			return
		}
		if req.Op == "restore" {
			v = c.restoreLock(true)
		} else {
			v = c.extendLock(ctx)
		}
	}
	// An HTTP response confirms receipt only. Never surface a success on
	// an unverified write, including a lost reply followed by rollback.
	ok := true
	switch req.Op {
	case "recheck_external":
		ok = v.State == "recovering" && v.ExternalReview != ""
	case "finish_external":
		ok = v.State == "ended_external"
	case "serving":
		ok = v.State == "measured"
	case "observe":
		ok = v.State == "observed"
	case "review":
		ok = v.State == "reviewed"
	case "apply":
		ok = v.State == "trial"
	case "extend":
		ok = v.State == "trial" && c.modem.extended && v.Token != req.Token
	case "restore":
		ok = v.State == "restored"
	}
	status := 200
	if !ok {
		status = 409
	}
	writeJSON(w, status, map[string]any{"ok": ok, "detail": v.Detail, "lock": v})
}
