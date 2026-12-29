package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/notify"
)

// 使用真实环形记录器和采样入口，替换上游读数与通知出口，不执行系统命令。
func TestBlackboxNotify621(t *testing.T) {
	globalJitterBlackbox.Clear()
	t.Cleanup(globalJitterBlackbox.Clear)
	s := newServer(t.TempDir())
	act := Activity{Known: true, HotspotActive: true, ClientsOnline: 1}
	s.blackboxActivityHook = func() (<-chan struct{}, Activity) { return nil, act }
	base := time.Now().Add(-time.Minute)
	r := blackboxAutorateReading{
		RTTMs: 90, BaseRTTMs: 20, rttSampledAtMs: base.UnixMilli(),
		CapacityBps: 10_000_000, UpCapacityBps: 10_000_000,
	}
	s.blackboxAutorateHook = func() (blackboxAutorateReading, bool) { return r, true }
	sample := func(offset int, force bool, reason string, want int) {
		t.Helper()
		count := 0
		_, incident := s.sampleBlackboxWithNotify(base.Add(time.Duration(offset)*time.Second), force, func(dir, key string) {
			if dir != s.hncDir || key != "network" {
				t.Fatalf("事件应只含本机目录和固定类别 %q %q", dir, key)
			}
			count++
		})
		got := ""
		if incident != nil {
			got = incident.Reason
		}
		if got != reason || count != want {
			t.Errorf("第 %d 秒定格 %q 通知 %d 次，预期 %q 通知 %d 次", offset, got, count, reason, want)
		}
	}
	sample(0, false, "rtt_spike", 1)
	sample(2, false, "", 0) // 重复读取同一探测
	act.HotspotActive = false
	sample(4, false, "rtt_spike", 0) // 休眠时返回上一条定格
	act.HotspotActive = true
	r.rttSampledAtMs = base.Add(6 * time.Second).UnixMilli()
	sample(6, true, "rtt_spike", 0) // API 手动采样
	r.RTTMs = 0
	r.ActualUpBps = 9_000_000
	sample(8, false, "bw_saturated", 1)
	r.ActualUpBps = 0
	sample(10, false, "", 0)
	device := func(mac string, at int) {
		s.lastSamples = map[string]rateSample{mac: {ts: base.Add(time.Duration(at) * time.Second)}}
		s.rates = map[string]rateOut{mac: {rxBps: 9_000_000}}
	}
	device("aa:11:22:33:44:55", 12)
	sample(12, false, "bw_saturated", 1)
	sample(24, false, "bw_saturated", 0) // 设备快照读失败时旧速率不应再次提醒
	device("02:5e:00:00:00:01", 26)
	sample(26, false, "bw_saturated", 0)
}

func TestBackupNotifications621(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	const name = "notifications.json"
	path := filepath.Join(src, "data", name)
	cfg := notify.Defaults()
	cfg.Network = true
	cfg.Mode = "shell"
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, path, string(b))
	writeFileT(t, filepath.Join(src, "run", "notification_last.json"), "{}")
	bundle, err := ExportBackupBundle(src)
	if err != nil || len(bundle.Files) != 1 || bundle.Files[name] == nil {
		t.Fatalf("只能导出配置，不能导出投递回执 %v %v", bundle.Files, err)
	}
	body, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(dst)
	req := httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.1:12345"
	rec := httptest.NewRecorder()
	s.apiBackupPost(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("远程不应恢复本机通知配置，收到 %d", rec.Code)
	}
	if _, err := os.Lstat(filepath.Join(dst, "data", name)); !os.IsNotExist(err) {
		t.Fatal("拒绝远程恢复后目标仍被修改")
	}
	if _, err := RestoreBackupBundle(dst, bundle); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if got, _, err := notify.Load(dst); err != nil || got != cfg {
			t.Fatalf("读取恢复的通知配置失败 %+v %v", got, err)
		}
	}
	check()
	invalid := bytes.Replace(b, []byte(`"shell"`), []byte(`"other"`), 1)
	writeFileT(t, path, string(invalid))
	if _, err := ExportBackupBundle(src); err == nil {
		t.Fatal("损坏的通知配置不能导出")
	}
	// 即使包含正确的摘要也不能以错误配置覆盖本机选项。
	bundle.Files[name] = invalid
	bundle.SHA256, bundle.FileSHA256 = computeBackupManifestSHA256(map[string][]byte{name: invalid})
	if _, err := RestoreBackupBundle(dst, bundle); err == nil || !strings.Contains(err.Error(), name) {
		t.Fatalf("备份校验未拒绝无效通知方式 %v", err)
	}
	check()

	// 同一配置也要能通过升级哨兵的离线事务回滚。
	tmp := filepath.Join(dst, ".prev.tmp")
	if err := os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	if err := rollbackConfig(dst, "snapshot"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dst, ".prev")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dst, "data", name)); err != nil {
		t.Fatal(err)
	}
	if err := rollbackConfig(dst, "restore"); err != nil {
		t.Fatal(err)
	}
	check()
}
