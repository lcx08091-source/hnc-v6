package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func localMutationReq620(path, body, ct string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", ct)
	r.Header.Set("X-HNC-CSRF", "1")
	r.RemoteAddr = "127.0.0.1:41811"
	return r
}

func TestMutationEnvelope620(t *testing.T) {
	for _, spec := range []struct {
		title, media, suffix string
		status               int
	}{
		{"charset", "Application/JSON; charset=UTF-8", "", 200},
		{"wrong", "application/json-patch+json", "", 415},
		{"invalid", "application/json; charset", "", 415},
		{"joined", "application/json", "{}", 400},
		{"nul", "application/json", "\u0000", 400},
		{"oversize", "application/json", strings.Repeat(" ", 16385), 413},
	} {
		t.Run(spec.title, func(t *testing.T) {
			d := t.TempDir()
			if err := os.Mkdir(filepath.Join(d, "run"), 0700); err != nil {
				t.Fatal(err)
			}
			s := newServer(d)
			if err := os.MkdirAll(filepath.Join(d, "data"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := writeStudioPolicy(d, selfStudioPolicy{Mode: "off", PrevMode: "off"}); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.requireMutation(s.apiAutoExpandToggle)(w, localMutationReq620("/api/self/auto_expand/toggle", `{"enabled":true}`+spec.suffix, spec.media))
			_, err := os.Stat(s.autoExpandFlagPath())
			// 授权仍关闭。合法请求只能修改偏好，不能凭此创建运行授权。
			p := loadStudioPolicy(d)
			if w.Code != spec.status || !os.IsNotExist(err) || p.Mode != "off" || p.AutoExpand != (spec.status == 200) {
				t.Errorf("toggle %d: %s, flag err=%v", w.Code, w.Body.String(), err)
			}
			w = httptest.NewRecorder()
			s.handleAction(w, localMutationReq620("/api/action", `{"action":"sim_set","params":{"enabled":"true"}}`+spec.suffix, spec.media))
			want := spec.status
			// /api/action 的既有协议将超过 16KiB 的 JSON 统一映射为 400。
			if want == 413 {
				want = 400
			}
			_, err = os.Stat(simPath(d))
			if w.Code != want || (err == nil) != (want == 200) {
				t.Fatalf("action %d: %s, sim err=%v", w.Code, w.Body.String(), err)
			}
		})
	}
}

func TestBackupCallerMustBeLocal620(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/restore", nil)
	if isBackupLoopbackAllowed(r) {
		t.Fatal("test defaults must not count as local")
	}
	r.RemoteAddr = "[::1]:4242"
	if !isBackupLoopbackAllowed(r) {
		t.Fatal("expected IPv6 loopback")
	}
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Forwarded-For", "127.0.0.1")
	if isBackupLoopbackAllowed(r) {
		t.Fatal("forwarding header changes local authorization")
	}
}

// 在读完整个 JSON 之后取消。即使操作锁随后释放，已撤销的请求也不能继续改文件。
func TestMutationCanceled620(t *testing.T) {
	dir := t.TempDir()
	s := newServer(dir)
	s.actionMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := localMutationReq620("/api/action", `{"action":"sim_set","params":{"enabled":"true"}}`, "application/json").WithContext(ctx)
	ready := make(chan struct{})
	r.Body = &cancelReadyBody620{ReadCloser: r.Body, ready: ready}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); s.handleAction(w, r) }()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		s.actionMu.Unlock()
		t.Fatal("request not read")
	}
	cancel()
	select {
	case <-done:
		s.actionMu.Unlock()
	case <-time.After(time.Second):
		s.actionMu.Unlock()
		<-done
		t.Error("disconnected client remained in queue")
	}
	if w.Code != http.StatusRequestTimeout {
		t.Errorf("cancelled request replied %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(simPath(dir)); !os.IsNotExist(err) {
		t.Fatal("cancelled action reached storage")
	}
	if !s.actionMu.TryLock() {
		t.Fatal("leaked action lock")
	}
	s.actionMu.Unlock()
}

type cancelReadyBody620 struct {
	io.ReadCloser
	ready chan struct{}
	once  sync.Once
}

func (r *cancelReadyBody620) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if err == io.EOF {
		r.once.Do(func() { close(r.ready) })
	}
	return n, err
}
