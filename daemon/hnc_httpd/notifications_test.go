package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hnc.io/dpid/notify"
)

const notificationURL = "/api/notifications"

func notifReq621(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:8123"
	r.Header.Set("X-HNC-Local-Admin", testAdminHexSecret)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-HNC-CSRF", "1")
	return r
}

func notifServer621(t *testing.T) *server {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(dir, localAdminSecretRelPath), testAdminHexSecret+"\n")
	return newServer(dir)
}

func TestNotificationsHTTP621(t *testing.T) {
	s := notifServer621(t)
	h := s.handler()
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	read := func(restarted bool) (notify.Config, string) {
		if restarted {
			h = newServer(s.hncDir).handler()
		}
		w := serve(notifReq621("GET", notificationURL, ""))
		var m struct {
			OK, Local bool
			Config    notify.Config
			Revision  string
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil || !m.OK || !m.Local || m.Revision == "" {
			t.Fatalf("GET %d: %s", w.Code, w.Body)
		}
		return m.Config, m.Revision
	}
	c, rev := read(false)
	if c != notify.Defaults() {
		t.Fatal(c)
	}
	c.Mode = "shell"
	c.Offline = true
	data, _ := json.Marshal(map[string]any{"revision": rev, "config": c})
	for _, header := range []string{"X-HNC-CSRF", "Content-Type", "X-HNC-Local-Admin"} {
		r := notifReq621("POST", notificationURL, string(data))
		r.Header.Del(header)
		if w := serve(r); w.Code < 400 {
			t.Fatal(header, w.Code, w.Body)
		}
	}
	for _, body := range []string{`{}`, `{"revision":"default","config":null}`, strings.Replace(string(data), "{", `{"revision":"default",`, 1)} {
		if w := serve(notifReq621("POST", notificationURL, body)); w.Code != 400 {
			t.Fatal(w.Code, w.Body)
		}
	}
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Go(func() { results <- serve(notifReq621("POST", notificationURL, string(data))).Code })
	}
	wg.Wait()
	a, b := <-results, <-results
	if !((a == 200 && b == 409) || (a == 409 && b == 200)) {
		t.Fatal(a, b)
	}
	if got, next := read(true); got != c || next == rev {
		t.Fatal(got, next)
	}
	if err := os.WriteFile(filepath.Join(s.hncDir, "data", "notifications.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*http.Request{notifReq621("GET", notificationURL, ""), notifReq621("POST", notificationURL, string(data)), notifReq621("POST", notificationURL+"/test", "{}")} {
		if w := serve(r); w.Code != 503 {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestNotificationsLocalOnly621(t *testing.T) {
	s := notifServer621(t)
	for _, tc := range []struct {
		method, path, body string
		code               int
	}{
		{"GET", notificationURL, "", 200},
		{"POST", notificationURL, "{}", 403},
		{"POST", notificationURL + "/test", "{}", 403},
	} {
		r := notifReq621(tc.method, tc.path, tc.body)
		r.RemoteAddr = "192.0.2.1:5678"
		w := httptest.NewRecorder()
		if tc.path == notificationURL {
			s.apiNotifications(w, r)
		} else {
			s.apiNotificationTest(w, r)
		}
		if w.Code != tc.code || (tc.method == "GET" && !strings.Contains(w.Body.String(), `"local":false`)) {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestNotificationsExplicit621(t *testing.T) {
	s := notifServer621(t)
	c, rev, err := notify.Load(s.hncDir)
	if err != nil {
		t.Fatal(err)
	}
	c.Mode = "root"
	c.Enabled = false
	if _, err = notify.Save(s.hncDir, rev, c); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	s.notificationTestSend = func(ctx context.Context, mode, tag, title, body string) notify.Result {
		if mode != "root" || !strings.HasPrefix(tag, "hnc_test_") || !strings.HasPrefix(title, "HNC 通知测试 · ") || body == "" {
			t.Error(mode, tag, title, body)
		}
		close(started)
		<-release
		return notify.Result{Status: "unconfirmed", Via: "root", Detail: "未确认"}
	}
	h := s.handler()
	call := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, notifReq621("POST", notificationURL+"/test", body))
		return w
	}
	for _, body := range []string{`{"title":"hello"}`, `{"mode":"shell"}`, "null", "{}{}", strings.Repeat(" ", 130) + "{}"} {
		if w := call(body); w.Code != 400 && w.Code != 413 {
			t.Fatal(w.Code, w.Body)
		}
	}
	resp := make(chan *httptest.ResponseRecorder, 1)
	go func() { resp <- call("{}") }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("test notification did not start")
	}
	blocked := call("{}")
	close(release)
	w := <-resp
	var result struct{ Result notify.Receipt }
	if blocked.Code != 429 || w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Result.Status != "unconfirmed" || result.Result.Category != "test" || !strings.Contains(result.Result.Detail, "通知测试") {
		t.Fatal(blocked.Code, w.Code, w.Body)
	}
	if last := notify.Last(s.hncDir); last == nil || result.Result != *last {
		t.Fatal(last)
	}
	if w := call("{}"); w.Code != 429 {
		t.Fatal("no cooldown", w.Code)
	}
}

// Two open WebViews may retain different choices. Only test the mode the
// requesting user has seen. Rejection must not deliver or start the cooldown.
func TestNotificationTestRevision(t *testing.T) {
	s := notifServer621(t)
	cfg, seen, err := notify.Load(s.hncDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mode = "root"
	current, err := notify.Save(s.hncDir, seen, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var modes []string
	s.notificationTestSend = func(_ context.Context, mode, tag, title, body string) notify.Result {
		modes = append(modes, mode)
		return notify.Result{Status: "posted", Via: mode}
	}
	h := s.handler()
	send := func(body string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, notifReq621("POST", notificationURL+"/test", body))
		if w.Code != want {
			t.Fatalf("expected HTTP %d, got %d %s", want, w.Code, w.Body)
		}
	}
	send(`{"revision":"`+seen+`"}`, http.StatusConflict)
	for _, invalid := range []string{`{"revision":null}`, `{"revision":false}`, `{"revision":""}`, `{"revision":"` + current + `","mode":"shell"}`} {
		send(invalid, http.StatusBadRequest)
	}
	if len(modes) != 0 || notify.Last(s.hncDir) != nil {
		t.Fatalf("rejected request delivered unexpectedly: %v", modes)
	}
	send(`{"revision":"`+current+`"}`, http.StatusOK)
	if len(modes) != 1 || modes[0] != "root" {
		t.Fatalf("unexpected deliveries: %v", modes)
	}
}
