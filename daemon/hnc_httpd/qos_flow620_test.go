//go:build linux || android

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQoSFlow620InvalidBatch(t *testing.T) {
	for _, bad := range []string{"0", "49", "121", "85.2", "75x", ""} {
		t.Run("scale="+bad, func(t *testing.T) {
			dir, p := limitSlotEnv(t, `{"devices":{},"tc_qos_mode":"compat","tc_qos_scale":66}`)
			old, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			r := actionQosSet(dir, map[string]string{"mode": "precise", "scale": bad})
			if r.OK || r.Error != "bad params" {
				t.Fatal(r)
			}
			if cur, e := os.ReadFile(p); e != nil || string(cur) != string(old) {
				t.Errorf("非法组合部分落盘 %s %v", cur, e)
			}
			if _, e := os.Stat(filepath.Join(dir, "run", "tc_qos_mode")); !os.IsNotExist(e) {
				t.Error("非法组合污染运行缓存")
			}
		})
	}
}

func TestQoSFlow620SavedIntent(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	path := filepath.Join(dir, "run", "tc_qos_scale")
	r := actionQosSet(dir, map[string]string{"mode": "precise", "scale": "75"})
	if !r.OK {
		t.Fatal(r)
	}
	s := &server{hncDir: dir}
	for _, stale := range []bool{true, false} {
		if stale {
			writeFileT(t, path, "105\n")
			writeFileT(t, filepath.Join(dir, "run", "tc_qos_mode"), "compat\n")
		} else {
			for _, file := range []string{"tc_qos_mode", "tc_qos_scale"} {
				if err := os.Remove(filepath.Join(dir, "run", file)); err != nil {
					t.Fatal(err)
				}
			}
		}
		got := configHTTP(t, s.apiConfig, "/api/config", 200)
		if got["tc_qos_scale"] != float64(75) || got["tc_qos_mode"] != "precise" {
			t.Errorf("持久值未生效 stale=%t mode=%v percent=%v", stale, got["tc_qos_mode"], got["tc_qos_scale"])
		}
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	r = actionQosSet(dir, map[string]string{"mode": "compat", "scale": "80"})
	got := configHTTP(t, s.apiConfig, "/api/config", 200)
	if r.OK || r.Status != actionStatusPartial || r.Steps["config"] != actionStepVerified || r.Steps["cache"] != actionStepFailed ||
		got["tc_qos_scale"] != float64(80) || got["tc_qos_mode"] != "compat" {
		t.Fatalf("缓存更新失败未独立回报 %v mode=%v percent=%v", r, got["tc_qos_mode"], got["tc_qos_scale"])
	}
}

func TestQoSFlow620Evidence(t *testing.T) {
	f := newEvidenceFixture()
	read := f.env.ReadFile
	f.env.ReadFile = func(path string) ([]byte, error) {
		if filepath.Base(path) == "tc_qos_fallback" {
			return []byte("root_htb wlan2 8\n"), nil
		}
		return read(path)
	}
	f.rules = strings.Replace(f.rules, "{", `{"tc_qos_scale":75,`, 1)
	s := f.down["1:16"]
	s.CeilKbps = 3750
	f.down["1:16"] = s
	d := f.sample(t, "idle", "baseline")
	b, _ := json.Marshal(d)
	var raw map[string]any
	if json.Unmarshal(b, &raw) != nil || d.DownLimitMbps != 5 || d.DownKernelCeilKbps != 3750 || raw["down_calibrated_kbps"] != float64(3750) || raw["down_scale_percent"] != float64(75) {
		t.Fatalf("请求、校准、测量未分开: %s", b)
	}
	s.CeilKbps = 5000
	f.down["1:16"] = s
	f.sample(t, "missing_rule", "htb_down_rate_mismatch")
	// 校准比例变了，不能把旧设备上次计数当成这次的基线。
	f.rules = strings.Replace(f.rules, `"tc_qos_scale":75`, `"tc_qos_scale":100`, 1)
	d = f.sample(t, "idle", "baseline")
	if d.DownObservedKbpsReady {
		t.Fatal("校准变化没有重建基线")
	}
	f.rules = strings.Replace(f.rules, `"tc_qos_scale":100`, `"tc_qos_scale":75`, 1)
	f.idx++
	f.sample(t, "idle", "baseline")
}

func TestQoSFlow620NativeRestore(t *testing.T) {
	for _, marker := range []string{"root_htb ap0 99", "root_htb ap0 100", "root_htb other 99"} {
		t.Run(marker, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "ap0")
			origProbe := v6CollectProbeInputsFn
			t.Cleanup(func() { v6CollectProbeInputsFn = origProbe })
			v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput {
				return []V6IfaceProbeInput{{Name: "ap0", Ifindex: 99, OperUp: true, IPv4CIDRs: []string{"192.168.43.1/24"}}}
			}
			writeFileT(t, filepath.Join(dir, "run", "tc_qos_fallback"), marker+"\n")
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"tc_qos_scale":75,"devices":{"aa:bb:cc:dd:ee:11":{"mark_id":2,"ip":"192.168.43.21","limit_enabled":true,"down_mbps":20,"up_mbps":8}}}`)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"aa:bb:cc:dd:ee:11":{"ip":"192.168.43.21","online":true}}`)
			newMockPoliceKernel(t)
			s := &server{hncDir: dir}
			k := installLimitRestoreKernel(t, s)
			rep, err := s.NativeFullRestoreV6()
			want := "20"
			if marker == "root_htb ap0 99" {
				want = "15"
			}
			if got, ok := k.rate(99, 2); err != nil || !ok || got != hnc08Bps(t, want) || rep.DevicesRestored != 1 {
				t.Fatalf("原生重放与本代校准不一致 got=%d want=%s 恢复=%d err=%v", got, want, rep.DevicesRestored, err)
			}
		})
	}
}
