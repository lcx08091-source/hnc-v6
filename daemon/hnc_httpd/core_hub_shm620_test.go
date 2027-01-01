package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

func TestCoreHubSHM620RevalidateOpenReader(t *testing.T) {
	if runInFreshHubProcess(t) {
		return
	}
	for _, kind := range []string{"symbolic", "hard"} {
		t.Run(kind, func(t *testing.T) {
			srv, _ := setupTestV6Server(t)
			hub := srv.CoreHub()
			defer hub.Close()
			run := filepath.Join(srv.hncDir, "run")
			path := shm.FilePath(run)
			peer := path + ".alias"
			read := func() (dpiShmReadResult, error) {
				t.Helper()
				got, _, err := hub.readAndDecodeShmLocked(run, path, time.Now(), false)
				return got, err
			}
			seed := func(count uint32) {
				t.Helper()
				w, err := shm.OpenWriter(run)
				if err != nil {
					t.Fatal(err)
				}
				if err := w.Write(shm.MonotonicNs(), count, 0, nil); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				got, err := read()
				if err != nil || !got.Valid || got.HotspotFlows != count {
					t.Fatalf("initial read valid=%t count=%d err=%v", got.Valid, got.HotspotFlows, err)
				}
			}
			seed(7)
			if kind == "symbolic" {
				if err := os.Rename(path, peer); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(peer, path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Link(path, peer); err != nil {
				t.Fatal(err)
			}
			got, err := read()
			if got.Valid || got.Source != "json_fallback" || got.FallbackReason == "" || err == nil {
				t.Errorf("cached alias read as normal valid=%t source=%q reason=%q err=%v", got.Valid, got.Source, got.FallbackReason, err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			seed(14)
		})
	}
}

// 请求临时打开的文件和后台持有的 reader 产生相同设备证据。
// 临时路径不发布过期帧的头信息，后台诊断仍保留失效原因和上次流数。
func TestShmDeviceSourcesAndStaleDiagnostics(t *testing.T) {
	s, dir := setupTestV6Server(t)
	run := filepath.Join(dir, "run")
	slot := shm.DeviceSlot{
		MAC: mustParseMAC6(t, listingMAC620), IPv4: mustParseIPv4Bytes(t, "192.0.2.9"),
		Flags: shm.FlagOnline | shm.FlagIPv4, RxBytes: 11, TxBytes: 13, ActiveFlows: 7,
	}
	writeTestShmFrameWithHost(t, run, []shm.DeviceSlot{slot}, 7, 31, 5)
	for _, cached := range []bool{false, true} {
		if cached {
			s.CoreHub()
		}
		now := time.Now()
		r := s.readDpiShmSnapshotReadonly(now)
		d := r.ByMAC[listingMAC620]
		if !r.Valid || r.DeviceCount != 1 || r.HotspotFlows != 7 || r.HostFlows != 31 || r.TotalLeaks != 5 ||
			d.IPv4 != "192.0.2.9" || d.RxBytes != 11 || d.TxBytes != 13 || d.ActiveFlows != 7 || d.Flags != slot.Flags {
			t.Fatalf("设备帧不一致 cached=%v %+v", cached, r)
		}
		old := s.readDpiShmSnapshotReadonly(now.Add(time.Minute))
		if old.Valid || !old.Stale || old.FallbackReason != "stale_snapshot" || old.ByMAC != nil ||
			old.Attached != cached || cached && (old.HostFlows != 31 || old.AgeMs <= 0 || old.Seq != r.Seq) ||
			!cached && (old.HostFlows != 0 || old.AgeMs != 0 || old.Seq != 0) {
			t.Fatalf("失效帧诊断异常 cached=%v %+v", cached, old)
		}
	}
	if r := s.readDpiShmSnapshotReadonly(time.Now()); !r.Valid || r.HotspotFlows != 7 {
		t.Fatalf("过期后未重新打开帧 %+v", r)
	}
}
