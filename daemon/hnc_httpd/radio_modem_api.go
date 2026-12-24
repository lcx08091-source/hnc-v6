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
	Op      string `json:"op"`
	Backend string `json:"backend,omitempty"`
	Token   string `json:"token,omitempty"`
	Slot    int    `json:"slot,omitempty"`
	Family  string `json:"family,omitempty"`
	Bands   []int  `json:"bands,omitempty"`
	Band    *int   `json:"band,omitempty"`
	Channel *int   `json:"channel,omitempty"`
	PCI     *int   `json:"pci,omitempty"`
	SCS     *int   `json:"scs,omitempty"`
}

func (r radioLockRequest) hasCell() bool {
	return r.Band != nil || r.Channel != nil || r.PCI != nil || r.SCS != nil
}
func (r radioLockRequest) valid() bool {
	plain := r.Family == "" && r.Bands == nil && !r.hasCell()
	switch r.Op {
	case "state":
		return plain && r.Token == "" && r.Slot == 0 && r.Backend == ""
	case "probe":
		return plain && r.Token == "" && (r.Slot == 1 || r.Slot == 2) && (r.Backend == "" || r.Backend == "qmi" || r.Backend == "android")
	case "apply":
		if r.Slot < 1 || r.Slot > 2 || len(r.Token) != 32 || r.Backend != "" {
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
	case "restore", "extend":
		return plain && r.Slot == 0 && len(r.Token) == 32 && r.Backend == ""
	}
	return false
}

type radioLockStatus struct {
	State     string                   `json:"state"`
	Detail    string                   `json:"detail"`
	Backend   string                   `json:"backend,omitempty"`
	Slot      int                      `json:"slot,omitempty"`
	Family    string                   `json:"family,omitempty"`
	Token     string                   `json:"token,omitempty"`
	Seconds   int                      `json:"seconds,omitempty"`
	CanExtend bool                     `json:"can_extend,omitempty"`
	Options   *qmibands.ControlOptions `json:"options,omitempty"`
	Ranges    *rangeOptions            `json:"ranges,omitempty"`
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
	if !a.preferenceMu.TryLock() {
		reject(409, "另一项蜂窝操作未完成，请稍后核对。")
		return
	}
	defer a.preferenceMu.Unlock()
	if !a.assessmentMu.TryLock() {
		reject(409, "正在测量，请稍后核对。")
		return
	}
	defer a.assessmentMu.Unlock()
	if !c.mu.TryLock() {
		reject(409, "正在核对试用记录，请稍后刷新。")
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
	if c.trial != nil && c.trial.Modem == nil {
		reject(409, "请先结束 4G / 5G 偏好试用。")
		return
	}
	ctx, done := context.WithTimeout(r.Context(), 30*time.Second)
	defer done()
	var v radioLockStatus
	switch req.Op {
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
	case "apply":
		if c.trial != nil {
			reject(409, "已有试用，请先恢复原设置。")
			return
		}
		v = c.startLock(ctx, req)
	case "extend", "restore":
		if c.trial == nil || c.token == "" || c.token != req.Token {
			reject(409, "试用状态已变化，请刷新。")
			return
		}
		if req.Op == "extend" && !c.lockStatus().CanExtend {
			reject(409, "试用已延长或暂不可延长。")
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
	case "apply":
		ok = v.State == "trial"
	case "extend":
		ok = v.State == "trial" && c.modem.extended
	case "restore":
		ok = v.State == "restored"
	}
	status := 200
	if !ok {
		status = 409
	}
	writeJSON(w, status, map[string]any{"ok": ok, "detail": v.Detail, "lock": v})
}
