package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/safeexec"
)

// The only long operation is a user-initiated survey. Mint a short-lived
// ticket before dispatch so even a late "cancel" cannot stop another request.
// No CellInfo, permission or modem handle survives the HTTP call.
type radioSurvey struct {
	mu       sync.Mutex
	kind     string
	ticket   string
	expires  time.Time
	cancel   context.CancelFunc
	next     time.Time
	nextScan time.Time
	runHook  func(context.Context, string) (radioSurveyResult, string)
}

func (a *radioSurvey) stop(ticket string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ticket != "" && ticket != a.ticket {
		return false
	}
	a.ticket = ""
	if a.cancel != nil {
		a.cancel()
	}
	return true
}

func (s *server) apiRadioSurvey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.requireMutationN(s.handleRadioSurvey, 192)(w, r)
}

func (s *server) handleRadioSurvey(w http.ResponseWriter, r *http.Request) {
	var p struct {
		Op    string `json:"op"`
		Kind  string `json:"kind"`
		Token string `json:"token"`
	}
	if !radioRequest(w, r, &p) {
		return
	}
	fail := func(status int, detail string) {
		writeActionResp(w, status, actionResp{Error: "survey unavailable", Detail: detail})
	}
	a := &s.radioAPI.survey
	validToken := len(p.Token) == 32 && p.Kind == ""
	switch {
	case p.Op == "prepare" && p.Token == "" && (p.Kind == "scan" || p.Kind == "refresh"):
	case p.Op == "run" && validToken:
	case p.Op == "cancel" && validToken:
		// Cancellation must not queue behind the operation it is stopping.
		if !a.stop(p.Token) {
			fail(409, "请求已结束或已变化")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "cancel_requested": true})
		return
	default:
		fail(400, "不支持的采样请求")
		return
	}
	if s.rejectExpiredAction(w, r) {
		return
	}
	if !s.radioAPI.preferenceMu.TryLock() {
		fail(409, "网络操作进行中，请稍后再试")
		return
	}
	defer s.radioAPI.preferenceMu.Unlock()
	if !s.radioAPI.assessmentMu.TryLock() {
		fail(409, "正在评估本机网络，请稍候")
		return
	}
	defer s.radioAPI.assessmentMu.Unlock()
	if !s.surveyIdle() {
		fail(409, "请先退出模拟模式或确认网络偏好已恢复")
		return
	}
	run := a.runHook
	if run == nil {
		if runtime.GOOS != "android" || os.Geteuid() != 0 || !usbDexOK(s.surveyDex()) {
			fail(503, "本机无法使用 Android 小区查询服务，可查看系统缓存")
			return
		}
		run = s.androidSurvey
	}
	a.mu.Lock()
	now := time.Now()
	switch {
	case s.draining.Load() || a.cancel != nil || r.Context().Err() != nil:
		a.mu.Unlock()
		fail(409, "暂时无法进行采样")
		return
	case p.Op == "run" && (p.Token != a.ticket || radioRemaining(a.expires) <= 0):
		a.mu.Unlock()
		fail(409, "确认已失效，请重新操作")
		return
	case now.Before(a.next):
		a.mu.Unlock()
		fail(429, "两次请求至少间隔 15 秒")
		return
	case (p.Kind == "scan" || p.Op == "run" && a.kind == "scan") && now.Before(a.nextScan):
		a.mu.Unlock()
		fail(429, "两次搜索至少间隔 2 分钟")
		return
	case p.Op == "prepare":
		token := radioChallenge()
		a.kind, a.ticket, a.expires = p.Kind, token, now.Add(30*time.Second)
		a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true, "kind": p.Kind, "token": token})
		return
	}
	kind := a.kind
	a.next = now.Add(15 * time.Second)
	budget := 11 * time.Second
	if kind == "scan" {
		a.nextScan = now.Add(2 * time.Minute)
		budget = 22 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	a.cancel = cancel
	a.mu.Unlock()
	defer cancel()
	result, problem := func() (radioSurveyResult, string) {
		// Retire the ticket before checking the outcome. A concurrent stop
		// either cancels this context under the same lock or gets a 409.
		defer func() {
			a.mu.Lock()
			a.ticket, a.kind, a.cancel = "", "", nil
			a.mu.Unlock()
		}()
		return run(ctx, kind)
	}()
	if ctx.Err() != nil || s.draining.Load() || s.simActive() {
		fail(503, "操作已中止，未采用采样结果")
		return
	}
	if problem != "" || result.Kind != kind {
		fail(503, surveyMessage(problem))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "survey": result})
}

// The preference mutex is held by the caller. Do not delay a pending
// recovery by holding the controller lock across a Binder call.
func (s *server) surveyIdle() bool {
	c := s.radioTrial
	if c == nil || s.draining.Load() || s.simActive() || !c.mu.TryLock() {
		return false
	}
	defer c.mu.Unlock()
	return !c.stopping && c.trial == nil && !c.loadFailed
}

func surveyMessage(code string) string {
	switch code {
	case "DENIED":
		return "系统未授权读取，请在本机查看系统缓存。"
	case "UNSUPPORTED":
		return "本机未提供所需的 Android 11 及以上电话服务。"
	case "LOCKED":
		return "请解锁手机并切回主用户。"
	case "LOCATION_OFF":
		return "系统定位已关闭，本次未取得小区数据。"
	case "CALL":
		return "通话期间暂停采样。"
	case "CHANGED":
		return "上网卡无法确认或发生变化，已丢弃本次结果。"
	case "CANCELLED":
		return "请求已取消。"
	case "TIMEOUT":
		return "等待新测量超时，可查看系统缓存。"
	case "FAILED":
		return "系统未返回完整的测量，请稍后再试。"
	default:
		return "未确认操作已完成，请勿连续重试。"
	}
}

func (s *server) surveyDex() string {
	return filepath.Join(s.hncDir, "bin", "hnc_applabel.dex")
}

func (s *server) androidSurvey(ctx context.Context, kind string) (radioSurveyResult, string) {
	var empty radioSurveyResult
	if runtime.GOOS != "android" || os.Geteuid() != 0 || !usbDexOK(s.surveyDex()) ||
		(kind != "refresh" && kind != "scan") || ctx.Err() != nil {
		return empty, "UNSUPPORTED"
	}
	raw, ok := surveyCommand(ctx, func(hard context.Context) *exec.Cmd {
		cmd := exec.CommandContext(hard, "/system/bin/app_process", "/", "io.hnc.applabel.RadioSurvey", kind)
		cmd.Env = append(hubSanitizedAndroidEnv(), "CLASSPATH="+s.surveyDex())
		return cmd
	})
	if !ok {
		// Only fixed codes are translated. No arbitrary system text is logged or returned.
		return empty, raw
	}
	if result, valid := decodeRadioSurvey(raw, kind, radioUptime()); valid {
		return result, ""
	}
	return empty, "UNCONFIRMED"
}

// First close the input pipe to give RadioSurvey time to call stopScan.
// A separate hard deadline bounds an unresponsive app_process and its group.
func surveyCommand(ctx context.Context, build func(context.Context) *exec.Cmd) (string, bool) {
	if ctx.Err() != nil {
		return "", false
	}
	in, keep, err := os.Pipe()
	if err != nil {
		return "", false
	}
	defer in.Close()
	defer keep.Close()
	hard, kill := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
	defer kill()
	stop := context.AfterFunc(ctx, func() {
		_ = keep.Close()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-hard.Done():
		case <-timer.C:
			kill()
		}
	})
	defer stop()
	cmd := safeexec.Harden(build(hard), 250*time.Millisecond)
	cmd.Stdin = in
	if ctx.Err() != nil {
		return "", false
	}
	out, overflow, err := safeexec.Capture(hard, cmd, surveyByteLimit, false)
	if overflow || ctx.Err() != nil || hard.Err() != nil {
		return "", false
	}
	return strings.TrimSuffix(string(out), "\n"), err == nil
}
