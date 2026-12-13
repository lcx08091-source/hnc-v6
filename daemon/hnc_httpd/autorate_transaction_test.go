package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func autoFixture(t *testing.T, ifb bool) (*server, *hnc07Kernel) {
	t.Helper()
	s, k := shaperFixture(t, ifb)
	s.autorate = newAutorateCtl(s.hncDir)
	s.autorate.bindServer(s)
	return s, k
}

func TestAutorateRejectsAmbiguousInputsBeforeWrite(t *testing.T) {
	s, k := autoFixture(t, true)
	n := k.writeCount()
	for key, val := range map[string]string{"enabled": "maybe", "down_min_mbps": "oops", "down_max_mbps": "0", "up_min_mbps": "0.9", "up_max_mbps": "10001", "rtt_delta_ms": "251", "min_percent": "3", "base_down_mbps": "Inf"} {
		p := map[string]string{"enabled": "true", key: val}
		r := actionAutorateSet(s, p)
		if r.OK || r.Error != "bad params" {
			t.Errorf("非法 %s 被接受 %+v", key, r)
		}
	}
	if _, err := os.Stat(s.autorate.configPath()); !os.IsNotExist(err) || n != k.writeCount() {
		t.Fatal("校验失败不应变更配置或队列")
	}
}

func TestAutoratePendingDoesNotReviveStaleInterface(t *testing.T) {
	s, k := autoFixture(t, true)
	n := k.writeCount()
	writeFileT(t, filepath.Join(s.hncDir, "run", "hnc_state"), "OFF\n")
	writeStub(t, s.hncDir, "device_detect.sh", "echo wlan0\n")
	r := actionAutorateSet(s, map[string]string{"enabled": "true"})
	if !r.OK || r.Status != actionStatusPendingSync || k.writeCount() != n || !newAutorateCtl(s.hncDir).Config().Enabled {
		t.Fatalf("热点关闭只应保存设置 %+v，写入次数 %d→%d", r, n, k.writeCount())
	}
}

func TestAutorateFailureRestoresPriorBaseline(t *testing.T) {
	for _, mode := range []string{"rejected", "wrong_ceil", "persist_error", "rollback_ignored"} {
		t.Run(mode, func(t *testing.T) {
			s, k := autoFixture(t, true)
			original := s.autorate.Config()
			if mode == "persist_error" || mode == "rollback_ignored" {
				if err := os.Mkdir(s.autorate.configPath(), 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := s.autorate.saveConfigToDisk(original); err != nil {
				t.Fatal(err)
			}
			a := s.shaperArbiter()
			hook := a.applyHook
			writes := 0
			a.applyHook = func(iface string, active bool, down, up int, prev bool) error {
				writes++
				if writes == 1 && mode != "persist_error" && mode != "rollback_ignored" {
					k.put(hnc07Down, 1, kbpsToBytesPerSec(5000))
					if mode == "rejected" {
						return errors.New("injected error")
					}
					return nil
				}
				// hnc07 的旧替身仅处理正值。模拟将已激活上行恢复为不限速，以及命令零退出但未生效。
				if up == 0 && mode != "rollback_ignored" {
					k.put(hnc07Up, 1, DefaultHTBRootRateBps)
				}
				return hook(iface, active, down, up, prev)
			}
			r := actionAutorateSet(s, map[string]string{"enabled": "true", "down_min_mbps": "5", "down_max_mbps": "8"})
			if r.OK || s.autorate.Config().Enabled || newAutorateCtl(s.hncDir).Config().Enabled || a.Snapshot().AutorateActive {
				t.Fatalf("应用失败后配置或仲裁器仍在使用新值 %+v", r)
			}
			if mode == "rollback_ignored" {
				if r.Steps["rollback"] != actionStepFailed || r.Status != actionStatusPartial || k.rate(hnc07Up, 1) == DefaultHTBRootRateBps {
					t.Fatalf("上行残留应识别为恢复失败 %+v", r)
				}
				return
			}
			if k.rate(hnc07Down, 1) != kbpsToBytesPerSec(11000) || k.rate(hnc07Up, 1) != DefaultHTBRootRateBps || writes < 2 || r.Steps["rollback"] != actionStepVerified {
				t.Fatalf("未核验恢复最初的下载速率 %+v, %d", r, k.rate(hnc07Down, 1))
			}
		})
	}
}

func TestAutorateRespectsMaximumAndPartialUpload(t *testing.T) {
	s, k := autoFixture(t, false)
	r := actionAutorateSet(s, map[string]string{"enabled": "true", "down_min_mbps": "8", "down_max_mbps": "8", "up_min_mbps": "4", "up_max_mbps": "4"})
	if !r.OK || r.Status != actionStatusPartial || r.Steps["up"] != actionStepUnsupported || k.rate(hnc07Down, 1) != kbpsToBytesPerSec(8000) {
		t.Fatalf("初始目标超限或误报上行 %+v，rate=%d", r, k.rate(hnc07Down, 1))
	}
}

func TestAutorateInFlightProbeCannotReapplyOldConfig(t *testing.T) {
	withAutorateTestHooks(t)
	s, k := autoFixture(t, true)
	cfg := defaultAutorateConfig()
	cfg.Enabled = true
	if r := s.autorate.ApplyConfig(cfg, hnc07Iface); !r.OK {
		t.Fatal(r)
	}
	now := time.Unix(1770000000, 0)
	var sent uint64
	autorateNowFn = func() time.Time { return now }
	autorateReadNetDevFn = func() ([]byte, error) {
		return formatSyntheticProcNetDev(hnc07Iface, 1000, sent, "rmnet_data0", 5000, 5000), nil
	}
	entered, proceed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	autorateProbeRTTFn = func(_ string, _ []string, _ *int) (float64, bool) { close(entered); <-proceed; return 50, true }
	s.autorateStep(cfg)
	now = now.Add(2 * time.Second)
	sent = 50000000
	go func() { defer close(done); s.autorateStep(cfg) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(proceed)
		t.Fatal("未开始采样")
	}
	next := cfg
	next.DownMinMbps, next.DownMaxMbps = 6, 7
	s.actionMu.Lock()
	result := s.autorate.ApplyConfig(next, hnc07Iface)
	s.actionMu.Unlock()
	close(proceed)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("采样阻塞")
	}
	if !result.OK || s.autorate.Snapshot().CurDownMbps > 7 || k.rate(hnc07Down, 1) > kbpsToBytesPerSec(7000) {
		t.Fatalf("过时观测覆盖用户新设置 %+v，rate=%d", result, k.rate(hnc07Down, 1))
	}
}
