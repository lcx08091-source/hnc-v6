package main

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/shm"
)

func TestSessionSHMPublish630(t *testing.T) {
	dir := t.TempDir()
	fd, err := acquireLock(filepath.Join(dir, lockFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer releaseLock(fd)
	g := &hotspotLease{fd: fd, run: dir}
	defer g.stop()
	prev := flowLog
	defer func() { flowLog = prev }()
	flowLog = output.NewFlowLog()
	flowLog.SetPath(filepath.Join(dir, "dpi_flows.json"))
	sw := output.NewWriter(filepath.Join(dir, "dpi_state.json"), "test")
	names := output.NewIPNameTable()
	names.SetPath(filepath.Join(dir, "dpi_ipname.json"))
	sw.SetIPNameTable(names)
	tracker := newSHMRuntimeTracker()
	g.resetHotspotSession(sw, tracker)
	sw.SetMode("ok", "", "wlan2", true, false, true)
	prevID := runfs.HotspotSession(dir)
	tracker.observePacket("aa:bb:cc:00:00:01", "192.0.2.15", "192.0.2.1", false, 443, 100, true, time.Now().Unix())
	pub := shmPublisher{runDir: dir}
	defer pub.close()
	reset := false
	publish := func() {
		t.Helper()
		sent, err := pub.flush(time.Now(), func(w *shm.Writer) error {
			return g.publishFrame(tracker, activity.Snapshot{}, func(slots []shm.DeviceSlot, hotspot, host uint32) error {
				// 固定重演最早可换代的时刻。若组帧与落盘间不能换代，留到本帧之后。
				if !reset && g.mu.TryLock() {
					g.mu.Unlock()
					g.resetHotspotSession(sw, tracker)
					reset = true
				}
				id, iface := sw.HotspotBinding()
				return w.WriteSession(shm.MonotonicNs(), hotspot, host, 0, 0, slots, id, iface)
			})
		})
		if err != nil || !sent {
			t.Fatal("共享帧未写入", err)
		}
	}
	publish()
	if !reset {
		g.resetHotspotSession(sw, tracker)
		reset = true
	}
	newID := runfs.HotspotSession(dir)
	generation, err := strconv.ParseInt(newID, 10, 64)
	if err != nil || newID == prevID {
		t.Fatal("换代失败", prevID, newID)
	}
	r, err := shm.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old, err := r.Read()
	if err != nil || old.Header.DeviceCount != 1 {
		t.Fatal("旧帧未包含预期设备", err)
	}
	if strconv.FormatInt(old.Header.HotspotSessionNS, 10) != prevID || old.Header.InterfaceName() != "wlan2" {
		t.Errorf("旧槽身份变化 %+v", old.Header)
	}
	if old.Header.UpdatedUnixNs >= generation {
		t.Errorf("旧设备被标为新会话，帧时间 %d，换代 %d", old.Header.UpdatedUnixNs, generation)
	}
	sw.SetMode("ok", "", "ap0", true, false, true)
	publish()
	next, err := r.Read()
	if err != nil || next.Header.DeviceCount != 0 || next.Header.UpdatedUnixNs < generation || next.Header.HotspotSessionNS != generation || next.Header.InterfaceName() != "ap0" {
		t.Fatal("换代后未能发布空帧", err)
	}
}
