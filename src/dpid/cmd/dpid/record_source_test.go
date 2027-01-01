package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
)

// 同一录制器会接收热点和已授权本机句柄的握手事件。验证无热点时确实有来源才开始。
func TestRecordSourceWithoutHotspot(t *testing.T) {
	for _, tc := range []struct {
		mode   Mode
		reason string
		want   string
	}{
		{ModeBlind, "no hotspot iface detected", "saved"},
		{ModeBlind, "invalid capture configuration", "rejected"},
		{ModeDisabled, "disable_capture=true", "rejected"},
		{ModeCrashLoop, "crash", "rejected"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				root := t.TempDir()
				cfg := Config{RunDir: filepath.Join(root, "run")}
				if err := os.Mkdir(cfg.RunDir, 0700); err != nil {
					t.Fatal(err)
				}
				sw := output.NewWriter(filepath.Join(cfg.RunDir, "dpi_state.json"), "test")
				sw.SetMode(string(tc.mode), tc.reason, "", false, false, false)
				rec := cfg.newRecorder(sw)
				defer rec.Close()
				if err := os.WriteFile(filepath.Join(cfg.RunDir, "capture_record.request"), []byte("1\n"), 0600); err != nil {
					t.Fatal(err)
				}
				advance := func(d time.Duration) { synctest.Wait(); synctest.Sleep(d); synctest.Wait() }
				flag := filepath.Join(cfg.RunDir, "self_capture.enabled")
				if tc.want == "saved" {
					advance(10 * time.Second)
					if rec.Status()["state"] != "waiting" {
						t.Fatal(rec.Status())
					}
				}
				if err := os.WriteFile(flag, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if tc.want == "saved" {
					advance(2 * time.Second)
					if rec.Status()["state"] != "waiting" {
						t.Fatal("只有开关，没有句柄", rec.Status())
					}
				}
				oldOpen := openCaptureFn
				defer func() { openCaptureFn = oldOpen }()
				openCaptureFn = func(capture.Options) (captureRunner, error) { return &fakeCaptureHandle{iface: "synthetic"}, nil }
				ctx, cancel := context.WithCancel(context.Background())
				lc := &liveCap{iface: "synthetic", done: make(chan struct{})}
				go runOneSelfCapture(ctx, cfg, lc, nil, nil, nil)
				defer func() { cancel(); <-lc.done }()
				synctest.Wait()
				if !lc.opened.Load() {
					t.Fatal("本机句柄没有打开")
				}
				if tc.want == "saved" {
					advance(2 * time.Second)
					if rec.Status()["recording"] != true {
						t.Fatal("无热点但本机来源已打开", rec.Status())
					}
					rec.Offer(false, []byte{1, 2, 3, 4}, capture.Event{Kind: capture.EventDNS})
					if err := os.Remove(flag); err != nil {
						t.Fatal(err)
					}
					advance(2 * time.Second)
					st := rec.Status()
					if st["state"] != "saved" {
						t.Fatal("已撤销授权，句柄关闭前须能结束", st)
					}
					b, err := os.ReadFile(filepath.Join(root, "exports", st["name"].(string)))
					if err != nil || len(b) != 44 || string(b[40:]) != "\x01\x02\x03\x04" {
						t.Fatal(len(b), err)
					}
				} else {
					advance(10 * time.Second)
					if rec.Status()["state"] != tc.want {
						t.Fatal("禁用、异常配置、崩溃保护不能录制", rec.Status())
					}
				}
			})
		})
	}
}
