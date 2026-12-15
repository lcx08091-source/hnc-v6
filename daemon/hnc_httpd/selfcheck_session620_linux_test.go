//go:build linux

package main

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// 进程和快照仍然新鲜时，换代中的旧样本不能通过自检。
func TestSelfcheckDPISession620(t *testing.T) {
	dir := fptDir(t)
	s := newServer(dir)
	f := fixtureColorOSQualcomm(dir)
	f.now = time.Now()
	env := f.scEnv()
	env.RealSystem = true // 只用临时目录的真实会话锁，进程和系统命令仍由 fixture 提供。
	c := &scCtx{env: env, ctx: context.Background()}
	set := holdDPISession620(t, dir)
	id := f.now.Add(-time.Second).UnixNano()
	path := f.h("run", "dpi_state.json")
	publish := func(stamp int64) {
		t.Helper()
		body := fmt.Sprintf(`{"hotspot_session_ns":"%[1]d","mode":"ok","generated_at":%[2]d,"stats_sampled_at":%[2]d,"last_capture_event_at":%[2]d,"stats":{"packets":10}}`, stamp, f.now.Unix())
		f.files[path] = body
		writeFile(t, path, body)
	}
	check := func(wantCapture, wantCheck string) {
		t.Helper()
		api := captureGETHandlerJSON(s.apiDPIState, "/api/dpi_state")
		for _, item := range scSectionIdent(c) {
			if item.ID == "dpi_state" {
				if api["capture_status"] != wantCapture || item.Status != wantCheck || item.Value != api["capture_reason"] {
					t.Errorf("API=%v (%v), 自检=%s (%s), 期望 %s / %s", api["capture_status"], api["capture_reason"], item.Status, item.Value, wantCapture, wantCheck)
				}
				return
			}
		}
		t.Fatal("缺少识别状态")
	}
	set("ready", id)
	publish(id)
	check("active", scOK)
	set("reset", id+1)
	check("blind", scWarn)
	set("ready", id+1)
	check("blind", scWarn)
	publish(id + 1)
	check("active", scOK)
}
