package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// 只移动当前计数器的时钟，模拟系统休眠期间没有写请求、开机时长仍在增加。
func writeClock650(wc *WriteCounter) func(time.Duration) {
	var elapsed time.Duration
	wc.nowNS = func() int64 { return elapsed.Nanoseconds() }
	return func(d time.Duration) { elapsed += d }
}

func TestWriteCooldown650Window(t *testing.T) {
	wc := NewWriteCounter()
	advance := writeClock650(wc)
	check := func(key string, want int64) {
		t.Helper()
		if allowed, sec := wc.CheckAndIncr(key); allowed != (want == 0) || sec != want {
			t.Fatalf("身份 %s 获准 %v，等待 %d 秒，预期等待 %d 秒", key, allowed, sec, want)
		}
	}
	advance(750 * time.Millisecond)
	check("wr-a", 0)
	advance(12 * time.Second)
	for range 59 {
		check("wr-a", 0)
	}
	check("wr-a", 48)
	check("wr-b", 0)
	advance(47*time.Second + 999*time.Millisecond)
	check("wr-a", 1)
	advance(time.Millisecond)
	check("wr-a", 0)
	check("wr-a", 12)
	advance(12 * time.Second)
	for range 59 {
		check("wr-a", 0)
	}
	check("wr-a", 48)
	advance(10 * time.Minute)
	wc.gc()
	if wc.Size() != 1 {
		t.Fatal("仅应回收较早停止写入的身份")
	}
	advance(time.Second)
	wc.gc()
	if wc.Size() != 0 {
		t.Fatal("写入身份未按期回收")
	}
}

func checkWriteReply650(t *testing.T, w *httptest.ResponseRecorder, status, retry int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("HTTP %d，预期 %d，正文 %s", w.Code, status, w.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	header := w.Header().Get("Retry-After")
	seconds, hasRetry := body["retry_after_sec"]
	if retry == 0 {
		if header != "" || hasRetry {
			t.Fatalf("意外的冷却提示 %q %s", header, w.Body)
		}
		return
	}
	if header != strconv.Itoa(retry) || seconds != float64(retry) ||
		body["ok"] != false || body["error"] != "write rate limited (60/min)" ||
		!strings.Contains(w.Header().Get("Cache-Control"), "no-store") ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("预期等待 %d 秒，实际 %q %s", retry, header, w.Body)
	}
}

const markRead650 = `{"action":"alert_mark_seen","params":{"ids":"read-650"}}`

func TestWriteCooldown650HTTP(t *testing.T) {
	s := notifServer621(t)
	advance := writeClock650(s.writeCounter)
	h := s.handler()
	cookie, tid, err := IssueToken(s.tokens, "本机浏览器", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	browser := func(method, path, body string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:45123"
		r.Header.Set("Origin", "http://127.0.0.1:8444")
		r.AddCookie(issuedCookieForReq(r, cookie))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-HNC-CSRF", "1")
		}
		return r
	}
	check := func(r *http.Request, status, retry int) {
		t.Helper()
		checkWriteReply650(t, featureResponse630(h, r), status, retry)
	}
	ackBody := seedRollbackAck(t, s)
	ack := func() *http.Request { return browser("POST", "/api/rollback_ack", ackBody) }
	action := func() *http.Request { return browser("POST", "/api/action", markRead650) }

	for range 59 {
		if ok, _ := s.writeCounter.CheckAndIncr("wr-" + tid); !ok {
			t.Fatal("原有写入配额不足")
		}
	}
	check(ack(), 200, 0)
	check(action(), 429, 60)
	advance(23400 * time.Millisecond)
	check(ack(), 429, 37)
	check(action(), 429, 37)
	if _, err := os.Stat(filepath.Join(s.hncDir, "run", "alerts_seen.json")); !os.IsNotExist(err) {
		t.Fatal("被限流的操作产生了写入")
	}
	log, err := os.ReadFile(filepath.Join(s.hncDir, "logs", "audit.log"))
	if err != nil || strings.Count(string(log), "action=alert_mark_seen result=error detail=write rate limited") != 2 {
		t.Fatal("被限流的操作未按次审计", err)
	}

	// 同一浏览器仍可读取身份和订阅推送。本机管理器使用独立配额。
	check(browser("GET", "/api/whoami", ""), 200, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	stream := &readonlySSE620{ResponseRecorder: httptest.NewRecorder(), onFlush: cancel}
	h.ServeHTTP(stream, browser("GET", "/api/events", "").WithContext(ctx))
	if stream.Code != 200 || !stream.Flushed || !strings.HasPrefix(stream.Body.String(), "event: changed\n") {
		t.Fatal("写冷却影响了已授权的推送", stream.Code, stream.Body)
	}
	check(notifReq621("POST", "/api/rollback_ack", ackBody), 200, 0)
	for _, r := range []*http.Request{ack(), action()} {
		r.Header.Del("X-HNC-CSRF")
		check(r, 400, 0)
	}
	advance(36600 * time.Millisecond)
	check(action(), 200, 0)
	if data, err := os.ReadFile(filepath.Join(s.hncDir, "run", "alerts_seen.json")); err != nil || !strings.Contains(string(data), "read-650") {
		t.Fatal("窗口到期后写入未恢复", err)
	}
}

// 只剩一个名额时两个本机入口同时申请。只有获准的一方能改变文件。
func TestWriteCooldown650Concurrent(t *testing.T) {
	s := notifServer621(t)
	writeClock650(s.writeCounter)
	h := s.handler()
	for range 59 {
		if ok, _ := s.writeCounter.CheckAndIncr("wr-loopback"); !ok {
			t.Fatal("本机写入配额不足")
		}
	}
	reqs := []*http.Request{notifReq621("POST", "/api/action", markRead650), notifReq621("POST", "/api/rollback_ack", seedRollbackAck(t, s))}
	paths := []string{"run/alerts_seen.json", "data/rollback.ack"}
	replies := make([]*httptest.ResponseRecorder, len(reqs))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, r := range reqs {
		wg.Go(func() {
			<-start
			replies[i] = featureResponse630(h, r)
		})
	}
	close(start)
	wg.Wait()
	accepted := 0
	for i, w := range replies {
		_, err := os.Stat(filepath.Join(s.hncDir, paths[i]))
		if err == nil {
			accepted++
			checkWriteReply650(t, w, 200, 0)
		} else if os.IsNotExist(err) {
			checkWriteReply650(t, w, 429, 60)
		} else {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("仅剩一个名额，实际写入 %d 次", accepted)
	}
}
