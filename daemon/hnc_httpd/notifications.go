package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"time"

	"hnc.io/dpid/notify"
)

func (s *server) notificationSnapshot(w http.ResponseWriter, r *http.Request, c notify.Config, revision string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "local": isLoopbackRequest(r), "config": c, "revision": revision, "last": notify.Last(s.hncDir),
	})
}

func (s *server) apiNotifications(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		c, rev, err := notify.Load(s.hncDir)
		if err != nil || checkConfigWriteTarget(s.hncDir) != nil {
			configReadUnavailable(w, "系统通知设置")
			return
		}
		s.notificationSnapshot(w, r, c, rev)
		return
	}
	s.requireMutationN(s.saveNotifications, 8192)(w, r)
}

func notificationLocal(w http.ResponseWriter, r *http.Request) bool {
	if isLoopbackRequest(r) {
		return true
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "local only", "detail": "请在本机操作系统通知"})
	return false
}

func (s *server) saveNotifications(w http.ResponseWriter, r *http.Request) {
	if !notificationLocal(w, r) {
		return
	}
	var p struct {
		Revision string         `json:"revision"`
		Config   jsontext.Value `json:"config"`
	}
	b, err := io.ReadAll(r.Body)
	if err != nil || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil || p.Revision == "" {
		writeActionResp(w, 400, actionResp{Error: "bad params", Detail: "通知设置或版本缺失，请重新读取"})
		return
	}
	c, err := notify.DecodeConfig(p.Config)
	if err != nil {
		writeActionResp(w, 400, actionResp{Error: "bad config", Detail: "请检查通知选项和静默时间"})
		return
	}
	release, err := acquireCrossProcJSONLock(s.hncDir)
	if err != nil {
		writeActionResp(w, 503, actionResp{Error: "config busy", Detail: "配置忙，请稍后重试"})
		return
	}
	defer release()
	if s.rejectExpiredAction(w, r) {
		return
	}
	if checkConfigWriteTarget(s.hncDir) != nil {
		configReadUnavailable(w, "系统通知设置")
		return
	}
	rev, err := notify.Save(s.hncDir, p.Revision, c)
	if errors.Is(err, notify.ErrConflict) {
		writeActionResp(w, 409, actionResp{Error: "conflict", Detail: "通知设置已被修改，请重新读取"})
		return
	}
	if err != nil {
		writeActionResp(w, 503, actionResp{Error: "save failed", Detail: "无法确认通知设置已保存，请重新读取并检查存储空间"})
		return
	}
	s.notificationSnapshot(w, r, c, rev)
}

func (s *server) apiNotificationTest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.requireMutationN(s.testNotifications, 128)(w, r)
}

func (s *server) testNotifications(w http.ResponseWriter, r *http.Request) {
	if !notificationLocal(w, r) {
		return
	}
	b, err := io.ReadAll(r.Body)
	// 旧版页面发送 {}。新版只带所见配置版本，不能指定投递方式或正文。
	var p struct {
		Revision jsontext.Value `json:"revision"`
	}
	var expected string
	if err != nil || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil ||
		(len(p.Revision) != 0 && (json.Unmarshal(p.Revision, &expected) != nil || expected == "")) {
		writeActionResp(w, 400, actionResp{Error: "bad params", Detail: "仅允许试发固定文案"})
		return
	}
	c, revision, err := notify.Load(s.hncDir)
	if err != nil || checkConfigWriteTarget(s.hncDir) != nil {
		configReadUnavailable(w, "系统通知设置")
		return
	}
	if expected != "" && revision != expected {
		writeActionResp(w, http.StatusConflict, actionResp{Error: "conflict", Detail: "通知设置已变更，未试发，请核对后再操作"})
		return
	}
	if !s.notificationTestMu.TryLock() {
		writeActionResp(w, 429, actionResp{Error: "busy", Detail: "正在试发，请等待回执"})
		return
	}
	defer s.notificationTestMu.Unlock()
	// Cancellation after the middleware check must not charge the
	// cooldown or replace the last receipt with a non-attempt.
	if s.rejectExpiredAction(w, r) {
		return
	}
	if time.Since(s.notificationTestAt) < 5*time.Second {
		writeActionResp(w, 429, actionResp{Error: "rate limited", Detail: "请间隔 5 秒再试"})
		return
	}
	s.notificationTestAt = time.Now()
	result := notify.Test(r.Context(), s.hncDir, c.Mode, s.notificationTestSend)
	writeJSON(w, 200, map[string]any{"ok": true, "result": result})
}
