package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"sync"
	"time"
)

// No location-bearing responses on the tethered LAN. The authenticated local
// user explicitly starts every assessment. Closing the request cancels sampling.
type radioAPIState struct {
	survey               radioSurvey
	nextCapabilities     time.Time
	nextCellCapabilities time.Time
	cellCapabilitiesHook func(context.Context) radioCapabilities
	capabilitiesHook     func(context.Context) radioCapabilities
	quality              radioQualityHistory
	nextQuality          time.Time
	qualityHook          func(context.Context) (radioQualityResult, error)
	assessmentMu         sync.Mutex
	nextAssessment       time.Time
	preferenceMu         sync.Mutex
	assessHook           func(context.Context) (radioAssessment, error)
	preferenceHook       func(context.Context, string, string) (radioPreferenceStatus, error)
}

func radioRequest(w http.ResponseWriter, r *http.Request, p any) bool {
	if !isLoopbackRequest(r) {
		writeActionResp(w, http.StatusForbidden, actionResp{Error: "local only", Detail: "请在热点手机本机查看蜂窝网络"})
		return false
	}
	b, err := io.ReadAll(r.Body)
	b = bytes.TrimSpace(b)
	if err != nil || len(b) == 0 || b[0] != '{' || json.Unmarshal(b, p, json.RejectUnknownMembers(true)) != nil {
		writeActionResp(w, 400, actionResp{Error: "bad params", Detail: "不支持的蜂窝网络参数"})
		return false
	}
	return true
}
func (s *server) apiRadioAssess(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.requireMutationN(s.readRadioAssessment, 128)(w, r)
}
func (s *server) readRadioAssessment(w http.ResponseWriter, r *http.Request) {
	if !radioRequest(w, r, &struct{}{}) {
		return
	}
	a := &s.radioAPI
	if !a.assessmentMu.TryLock() {
		writeActionResp(w, 409, actionResp{Error: "busy", Detail: "正在评估，请稍候"})
		return
	}
	defer a.assessmentMu.Unlock()
	if time.Now().Before(a.nextAssessment) {
		writeActionResp(w, 429, actionResp{Error: "rate limited", Detail: "请稍后再评估"})
		return
	}
	a.nextAssessment = time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	assess := a.assessHook
	if assess == nil {
		assess = s.assessRadio
	}
	result, err := assess(ctx)
	if err != nil || ctx.Err() != nil {
		writeActionResp(w, 503, actionResp{Error: "assessment unavailable", Detail: "未取得有效的本机测量，请稍后重试"})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "assessment": result})
}
func (s *server) apiRadioPreference(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.requireMutationN(s.changeRadioPreference, 1024)(w, r)
}

func (s *server) changeRadioPreference(w http.ResponseWriter, r *http.Request) {
	var p struct {
		Op    string `json:"op"`
		Token string `json:"token"`
	}
	if !radioRequest(w, r, &p) {
		return
	}
	valid := false
	switch p.Op {
	case "state", "settings", "check":
		valid = p.Token == ""
	case "allow_nr", "disable_nr", "restore", "keep", "verify_nr":
		valid = len(p.Token) > 0 && len(p.Token) <= 256
	}
	if !valid {
		writeActionResp(w, 400, actionResp{Error: "bad params", Detail: "请先重新读取当前网络偏好"})
		return
	}
	a := &s.radioAPI
	if !a.preferenceMu.TryLock() {
		writeActionResp(w, 409, actionResp{Error: "busy", Detail: "另一项网络操作未完成"})
		return
	}
	defer a.preferenceMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	act := a.preferenceHook
	if act == nil {
		act = s.radioPreference
	}
	result, err := act(ctx, p.Op, p.Token)
	if err == errRadioBusy {
		writeActionResp(w, 409, actionResp{Error: "busy", Detail: err.Error()})
		return
	}
	if err != nil || ctx.Err() != nil {
		writeJSON(w, 409, map[string]any{"ok": false, "error": "operation unconfirmed", "detail": "网络操作未确认，请重新检查当前设置", "preference": result})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "preference": result})
}

// Measurements and network preference changes must never start simultaneously.
// No target or device can be supplied by the client.
func (s *server) apiRadioQuality(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.requireMutationN(s.measureRadioQuality, 128)(w, r)
}

func (s *server) measureRadioQuality(w http.ResponseWriter, r *http.Request) {
	if !radioRequest(w, r, &struct{}{}) {
		return
	}
	a := &s.radioAPI
	if !a.preferenceMu.TryLock() {
		writeActionResp(w, 409, actionResp{Error: "busy", Detail: "网络操作进行中，请稍后再测"})
		return
	}
	defer a.preferenceMu.Unlock()
	if time.Now().Before(a.nextQuality) {
		writeActionResp(w, 429, actionResp{Error: "rate limited", Detail: "两次时延测试至少间隔 15 秒"})
		return
	}
	a.nextQuality = time.Now().Add(15 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	measure := a.qualityHook
	if measure == nil {
		measure = s.radioQuality
	}
	result, err := measure(ctx)
	if err != nil || ctx.Err() != nil {
		writeActionResp(w, 503, actionResp{Error: "measurement unavailable", Detail: "测量中止，未确认链路时延"})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "quality": result})
}
