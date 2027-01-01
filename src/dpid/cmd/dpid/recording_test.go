package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
)

func TestRecorderFollowsCaptureMode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root := t.TempDir()
		run := filepath.Join(root, "run")
		if err := os.Mkdir(run, 0700); err != nil {
			t.Fatal(err)
		}
		sw := &output.Writer{}
		setMode := func(disabled bool, iface string) {
			path := filepath.Join(root, "config.json")
			if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"disable_capture":%t,"run_dir":%q}`, disabled, run)), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := readCaptureConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			mode, reason := decideMode(cfg, probe.Result{AFPacketAvailable: true, APIface: iface})
			sw.SetMode(string(mode), reason, iface, false, false, false)
		}
		setMode(true, "fake0")
		r := capture.NewRecorder(root, run, sw.CaptureMode)
		defer r.Close()
		step := func(d time.Duration) { synctest.Sleep(d); synctest.Wait() }
		request := func() {
			if err := os.WriteFile(filepath.Join(run, "capture_record.request"), []byte("1\n"), 0600); err != nil {
				t.Fatal(err)
			}
			step(10 * time.Second)
		}
		noFile := func() {
			files, err := filepath.Glob(filepath.Join(root, "exports", "rec-*.pcap"))
			if err != nil || len(files) != 0 {
				t.Fatal("无可用来源时产生了导出", files, err)
			}
		}
		request()
		if st := r.Status(); st["recording"] != false || st["reason_code"] != "capture_disabled" {
			t.Fatal(st)
		}
		t.Log("禁用采集", r.Status())
		noFile()
		setMode(false, "")
		request()
		if st := r.Status(); st["state"] != "waiting" || st["recording"] != false {
			t.Fatal(st)
		}
		t.Log("等待来源", r.Status())
		noFile()
		setMode(false, "fake0")
		step(2 * time.Second)
		if st := r.Status(); st["recording"] != true || st["minutes"] != 1 {
			t.Fatal(st)
		}
		r.Stop()
		files, err := filepath.Glob(filepath.Join(root, "exports", "rec-*.pcap"))
		if err != nil || len(files) != 1 {
			t.Fatal(files, err)
		}
		if b, err := os.ReadFile(files[0]); err != nil || len(b) != 24 {
			t.Fatal("可用且无事件时应导出空文件头", len(b), err)
		}
		t.Log("重新启用，零事件可正常保存 24 字节文件头")
		setMode(false, "")
		request()
		step(time.Minute)
		if st := r.Status(); st["reason_code"] != "source_timeout" {
			t.Fatal(st)
		}
		setMode(false, "fake0")
		step(10 * time.Second)
		if r.Status()["recording"] != false {
			t.Fatal("过期请求不应复活")
		}
		setMode(false, "")
		request()
		if st := r.Status(); st["state"] != "waiting" {
			t.Fatal("新请求不能继承上一次等待时限", st)
		}
		if err := os.WriteFile(filepath.Join(run, "capture_record.stop"), []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
		step(2 * time.Second)
		if st := r.Status(); st["state"] != "cancelled" {
			t.Fatal(st)
		}
		step(2 * time.Minute)
		request()
		if st := r.Status(); st["state"] != "waiting" {
			t.Fatal("已撤销请求不能影响下一次请求", st)
		}
		setMode(true, "fake0")
		step(2 * time.Second)
		if st := r.Status(); st["reason_code"] != "capture_disabled" {
			t.Fatal(st)
		}
	})
}
