package output

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestSelfSamplerNotify650(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, dir := selfSocketFixture(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ready, done := make(chan struct{}, 1), make(chan struct{})
		go func() {
			defer close(done)
			a.RunSamplerNotify(ctx, func() bool { return true }, ready)
		}()
		synctest.Wait()
		check := func(status string, last int64) {
			t.Helper()
			synctest.Wait()
			select {
			case <-ready:
				s := a.Snapshot()
				if s.LastAttribTick != last || s.AttributionStatus != status {
					t.Fatalf("通知时的状态 %q，末次采样 %d，期望 %s / %d", s.AttributionStatus, s.LastAttribTick, status, last)
				}
			default:
				t.Fatal("采样结束没有通知")
			}
		}
		time.Sleep(SelfAttribInterval)
		first := time.Now().Unix()
		check("active", first)
		for _, src := range selfAttribProcNetSources {
			if err := os.Remove(src.path); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(SelfAttribInterval)
		check("unavailable", first)
		if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte("header\n"), 0600); err != nil {
			t.Fatal(err)
		}
		a.SampleNow()
		check("partial", time.Now().Unix())
		// 即使主循环尚未读取通知，也能完成下一次采样并立刻退出。
		time.Sleep(2 * SelfAttribInterval)
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("通知积压导致停机阻塞")
		}
		check("partial", time.Now().Unix())
	})
}

func TestSelfPublishWhenHotspotIdle650(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dpi_state.json")
	w := NewWriter(path, "test")
	now := time.Now()
	mode := w.SetMode("ok", "", "ap0", true, false, false)
	stats := Stats{Packets: 4, FlowEvents: 1}
	w.ObserveCaptureStats(mode, stats, true, now)
	publish := func(at time.Time, enabled, write bool) {
		t.Helper()
		w.SetSelf(&SelfState{Enabled: enabled, LastAttribTick: at.Unix()})
		if err := w.FlushSelfIfIdle(at); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if !write {
			if !os.IsNotExist(err) {
				t.Fatalf("不应额外发布 %v", err)
			}
			return
		}
		var s State
		if err != nil || json.Unmarshal(raw, &s) != nil || s.Self == nil || s.Self.LastAttribTick != at.Unix() {
			t.Fatalf("缺少最新本机采样 %v", err)
		}
		if s.Mode == "ok" && (s.StatsSampledAt != now.Unix() || s.LastCaptureEventAt != now.Unix()) {
			t.Fatal("将本机活动误记为热点采样")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	publish(now.Add(SelfAttribInterval), true, false)
	publish(now.Add(2*SelfAttribInterval), true, true)
	w.SetMode("blind", "no hotspot iface detected", "", false, false, false)
	publish(now, false, false)
	publish(now, true, true)
	w.SetMode("disabled", "", "", false, false, false)
	publish(now, true, true)
}
