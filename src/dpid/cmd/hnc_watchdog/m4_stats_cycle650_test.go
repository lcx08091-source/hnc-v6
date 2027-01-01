package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/neigh"
)

// 保留写者原有的节拍和落盘逻辑，仅注入邻居、界面状态与采样结果。
// 用虚拟时钟精确经过五秒边界，期间不向写者发送邻居事件。
type statsCycle650 struct {
	runner *m4GoRunner
	entry  neigh.Entry
	src    *scriptedNeighSource
	view   atomic.Value
	calls  atomic.Int32
	bytes  atomic.Int64
	fail   atomic.Bool
}

func newStatsCycle650(t *testing.T, withClient bool) *statsCycle650 {
	t.Helper()
	c := &statsCycle650{
		src:   newScriptedNeighSource(4),
		entry: neigh.Entry{IfIndex: 7, MAC: "02:5a:00:00:00:01", IP: net.ParseIP("192.168.43.101"), State: neigh.NUDReachable},
	}
	c.view.Store(activity.Snapshot{OK: true, Level: activity.LevelActive, WebUI: true, Hotspot: true, Clients: 1})
	old := actSnapshotFn
	actSnapshotFn = func() activity.Snapshot { return c.view.Load().(activity.Snapshot) }
	t.Cleanup(func() { actSnapshotFn = old })
	c.runner = newBeta1TestRunner(t, 7,
		func() (m4NeighSource, error) { return c.src, nil },
		func(int) ([]neigh.Entry, error) {
			if withClient {
				return []neigh.Entry{c.entry}, nil
			}
			return nil, nil
		})
	c.runner.statsFn = func() (map[string][2]int64, error) {
		c.calls.Add(1)
		if c.fail.Load() {
			return nil, os.ErrPermission
		}
		n := c.bytes.Load()
		return map[string][2]int64{c.entry.IP.String(): {n, n / 2}}, nil
	}
	return c
}

func (c *statsCycle650) start(t *testing.T) {
	t.Helper()
	c.runner.start()
	t.Cleanup(func() {
		c.runner.Stop()
		<-c.runner.doneCh
	})
	advanceStats650(m4WriteHardRateMS * time.Millisecond)
	if c.calls.Load() != 1 {
		t.Fatalf("首次采样次数=%d", c.calls.Load())
	}
}

func advanceStats650(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func (c *statsCycle650) check(t *testing.T, calls int32, rx int64) {
	t.Helper()
	b, err := os.ReadFile(m4DevicesJSON)
	if err != nil {
		t.Fatal(err)
	}
	var rows map[string]struct {
		RX *int64 `json:"rx_bytes"`
		TX *int64 `json:"tx_bytes"`
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	row, ok := rows[c.entry.MAC]
	measured := row.RX != nil && row.TX != nil && *row.RX == rx && *row.TX == rx/2
	if !ok || c.calls.Load() != calls || rx >= 0 && !measured || rx < 0 && (row.RX != nil || row.TX != nil) {
		t.Fatalf("期望 %d 次采样、下行 %d，实际 %d 次，设备表 %s", calls, rx, c.calls.Load(), b)
	}
}

func TestM4StatsCycle650StableNeighbor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStatsCycle650(t, true)
		c.bytes.Store(100)
		c.start(t)
		c.check(t, 1, 100)
		seen := c.runner.table.SnapshotLastSeen()[c.entry.MAC]
		c.bytes.Store(300)
		advanceStats650(m4StatsTTL - time.Nanosecond)
		c.check(t, 1, 100)
		advanceStats650(time.Nanosecond)
		c.check(t, 2, 300)
		writes := m4GoWrites.Load()
		advanceStats650(m4StatsTTL)
		c.check(t, 3, 300)
		if m4GoWrites.Load() != writes || c.runner.table.SnapshotLastSeen()[c.entry.MAC] != seen {
			t.Fatal("相同计数重复落盘，或采样改变了邻居的活动时间")
		}
	})
}

func TestM4StatsCycle650ReadFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStatsCycle650(t, true)
		c.fail.Store(true)
		c.start(t)
		c.check(t, 1, -1)
		advanceStats650(m4StatsTTL)
		c.check(t, 2, -1)
		c.fail.Store(false)
		advanceStats650(m4StatsTTL)
		c.check(t, 3, 0)
		c.fail.Store(true)
		c.bytes.Store(400)
		advanceStats650(2*m4StatsTTL - time.Nanosecond)
		c.check(t, 4, 0)
		c.fail.Store(false)
		advanceStats650(time.Nanosecond)
		c.check(t, 5, 400)
	})
}

func TestM4StatsCycle650Activity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStatsCycle650(t, true)
		c.start(t)
		c.bytes.Store(600)
		active := c.view.Load().(activity.Snapshot)
		for _, s := range []activity.Snapshot{
			{OK: false, Hotspot: true, WebUI: true, Clients: 1},
			{OK: true, Level: activity.LevelHotspotOff, WebUI: true},
			{OK: true, Level: activity.LevelNoClients, Hotspot: true, WebUI: true},
			{OK: true, Level: activity.LevelActive, Hotspot: true, Clients: 1},
			{OK: true, Level: activity.LevelBackground, Hotspot: true, Quiet: true, Clients: 1},
		} {
			c.view.Store(s)
			advanceStats650(m4StatsTTL)
			c.check(t, 1, 0)
		}
		c.view.Store(active)
		advanceStats650(m4StatsTTL)
		c.check(t, 2, 600)
	})
}

func TestM4StatsCycle650NoOwner(t *testing.T) {
	for _, mode := range []string{"无设备", "仅保留身份"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newStatsCycle650(t, mode == "仅保留身份")
				c.start(t)
				if mode == "仅保留身份" {
					if !c.runner.table.FullSync(nil, time.Now()) || c.runner.table.Count() != 1 {
						t.Fatal("未进入暂留状态")
					}
				}
				before := c.runner.tickN.Load()
				advanceStats650(2 * m4StatsTTL)
				if n := c.calls.Load(); n != 1 {
					t.Fatalf("无有效归属仍采样 %d 次", n)
				}
				if n := c.runner.tickN.Load() - before; n != int64(2*m4StatsTTL/(m4IdleTickMS*time.Millisecond)) {
					t.Fatalf("待机节拍发生变化，实际 %d 次", n)
				}
			})
		})
	}
}

func TestM4StatsCycle650RefreshPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStatsCycle650(t, true)
		c.start(t)
		advanceStats650(4 * time.Second)
		c.bytes.Store(200)
		if err := os.WriteFile(m4RefreshFile, []byte("stats-cycle\n"), 0600); err != nil {
			t.Fatal(err)
		}
		advanceStats650(m4IdleTickMS * time.Millisecond)
		c.check(t, 2, 200)
		if readNonce(m4RefreshAckFile) != "stats-cycle" {
			t.Fatal("手动刷新没有及时回执")
		}
		c.bytes.Store(400)
		advanceStats650(m4StatsTTL - time.Nanosecond)
		c.check(t, 2, 200)
		advanceStats650(time.Nanosecond)
		c.check(t, 3, 400)
	})
}

func TestM4StatsCycle650RetryPublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newStatsCycle650(t, true)
		c.start(t)
		c.bytes.Store(600)
		if err := os.Remove(m4DevicesFlat); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(m4DevicesFlat, 0700); err != nil {
			t.Fatal(err)
		}
		failures := m4GoWriteFails.Load()
		advanceStats650(m4StatsTTL)
		if m4GoWriteFails.Load() != failures+1 {
			t.Fatal("补采没有经历预期的派生表写入失败")
		}
		if err := os.Remove(m4DevicesFlat); err != nil {
			t.Fatal(err)
		}
		advanceStats650(time.Second - time.Nanosecond)
		if _, err := os.Stat(m4DevicesFlat); !os.IsNotExist(err) {
			t.Fatal("退避未满就重复写盘")
		}
		advanceStats650(time.Nanosecond)
		if b, err := os.ReadFile(m4DevicesFlat); err != nil || string(b) != string(c.runner.table.RenderFlat()) {
			t.Fatalf("重试未补齐派生表 %q %v", b, err)
		}
		c.check(t, 2, 600)
	})
}

func TestM4StatsCycleAfterInstall(t *testing.T) {
	for _, step := range []string{"unmeasured", "ready", "readFailed"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newStatsCycle650(t, true)
				c.view.Store(activity.Snapshot{OK: true, Hotspot: true, Clients: 1, Level: activity.LevelBackground, Quiet: true})
				priorDir := natRunDir
				natRunDir = filepath.Dir(m4DevicesFlat)
				t.Cleanup(func() { natRunDir = priorDir })
				if err := os.WriteFile(filepath.Join(natRunDir, "hnc_state"), []byte("ACTIVE:wlan2\n"), 0600); err != nil {
					t.Fatal(err)
				}
				installed := filepath.Join(natRunDir, "rules.ready")
				iptablesMgrPath = filepath.Join(natRunDir, "install")
				script := `[ "$1" = ensure_stats_online ] && [ "$2" = add_only ] && echo ok > "` + installed + `"`
				if err := os.WriteFile(iptablesMgrPath, []byte(script), 0600); err != nil {
					t.Fatal(err)
				}
				c.runner.statsFn = func() (map[string][2]int64, error) {
					c.calls.Add(1)
					if step != "ready" {
						if _, err := os.Stat(installed); err != nil {
							return map[string][2]int64{}, nil
						}
						if step == "readFailed" {
							return nil, os.ErrPermission
						}
					}
					return map[string][2]int64{c.entry.IP.String(): {48, 24}}, nil
				}
				c.start(t)
				if _, err := os.Stat(installed); err != nil {
					t.Fatal("首次补装未执行", err)
				}
				calls, rx := int32(2), int64(48)
				if step == "ready" {
					calls = 1
				} else {
					c.check(t, 1, -1)
				}
				if step == "readFailed" {
					rx = -1
				}
				advanceStats650(m4IdleTickMS * time.Millisecond)
				c.check(t, calls, rx)
				advanceStats650(2 * m4StatsTTL)
				c.check(t, calls, rx)
			})
		})
	}
}
