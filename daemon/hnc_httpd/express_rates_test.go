package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 未设置静态上限时也不能从旧的运行文件复活已停用的调速，尤其不能误限上行。
func TestExpressUsesActiveShaperOnly(t *testing.T) {
	s, _, dir := newV6TestMux(t)
	e := s.v6State().express
	stale := filepath.Join(dir, "run", "autorate.json")
	writeFileT(t, stale, `{"enabled":true,"cur_down_mbps":90,"cur_up_mbps":15}`)
	check := func(why string, down, up int) {
		t.Helper()
		if d, u := e.computeBgCeilKbps(80), e.computeUpBgCeilKbps(80); d != down || u != up {
			t.Errorf("%s: got %d/%d, want %d/%d", why, d, u, down, up)
		}
	}
	check("disabled", expressBackgroundKbps(dpDefaultRootRateKbp, 80), 0)
	c := s.autorate
	c.mu.Lock()
	c.st.Enabled, c.st.State, c.st.CurDownMbps, c.st.CurUpMbps = true, "active", 240, 20
	c.mu.Unlock()
	check("live controller", 192000, 16000)
	c.mu.Lock()
	c.st.State, c.st.SleepReason = "sleeping", "hotspot_off"
	c.mu.Unlock()
	check("hotspot off", expressBackgroundKbps(dpDefaultRootRateKbp, 80), 0)

	// 旧版无调速控制器的入口仍可使用运行文件。删除该文件立刻撤销两方向。
	s.autorate = nil
	check("legacy", 72000, 12000)
	if err := os.Remove(stale); err != nil {
		t.Fatal(err)
	}
	check("legacy cleared", expressBackgroundKbps(dpDefaultRootRateKbp, 80), 0)
}
