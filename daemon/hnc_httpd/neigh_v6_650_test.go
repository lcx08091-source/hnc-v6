//go:build linux

package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

const (
	neighMAC650     = "aa:bb:cc:dd:ee:05"
	neighOther650   = "aa:bb:cc:dd:ee:06"
	neighHeader650  = "#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=5 ifbindex=6"
	neighSession650 = 1797218550000000000
)

func neighEvent650(mac, ip string, state uint16) neighEvent {
	return neighEvent{Family: syscall.AF_INET6, Ifindex: 5, IP: net.ParseIP(ip), MAC: mac, Del: state == 0, State: state}
}

func neighSnapshot650(t *testing.T, dir, mac, data string, ns int64) {
	t.Helper()
	path := filepath.Join(dir, "run", "v6", mac)
	writeFile(t, path, data)
	stamp := time.Unix(0, ns)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

// 固定快照开机秒与队列时钟，不依赖宿主机网卡、开机时间或调度延迟。
func neighFilter650(t *testing.T) (*v6NeighFilter, func(string, int64)) {
	t.Helper()
	// 活动通知通道也要属于当前虚拟时钟，避免等待真实外部事件。
	actState.mu.Lock()
	oldActivity, oldCh, oldEpoch := actState.cur.Load(), actState.ch, actState.idleEpoch.Load()
	actState.ch = make(chan struct{})
	actState.cur.Store(&Activity{Level: lvlActive, Known: true, HotspotActive: true, ClientsOnline: 1})
	actState.mu.Unlock()
	t.Cleanup(func() {
		actState.mu.Lock()
		defer actState.mu.Unlock()
		actState.ch = oldCh
		actState.cur.Store(oldActivity)
		actState.idleEpoch.Store(oldEpoch)
	})
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	neighSnapshot650(t, dir, neighMAC650, neighHeader650+"\n2408:1::5 1000\n2408:1::6 1000\n2408:1::7 1003\n", neighSession650+int64(time.Second))
	neighSnapshot650(t, dir, neighOther650, "#hnc_v6 iface=wlan2 mark=6 ing=0 ifindex=5 ifbindex=0\n2408:1::8 1000\n", neighSession650+int64(time.Second))
	set := holdDPISession620(t, dir)
	set("ready", neighSession650)
	f := newV6NeighFilter(dir, func() string { return readHotspotIfaceName(dir) })
	f.ifindexFn = func(name string) int { return map[string]int{"wlan2": 5, "ifb0": 6}[name] }
	start := time.Now()
	f.uptime = func() time.Duration { return 1298*time.Second + time.Since(start) }
	return f, set
}

func TestV6NeighReviewState650(t *testing.T) {
	t.Setenv("HNC_V6_GRACE", "300")
	for _, tc := range []struct {
		name  string
		mac   string
		state uint16
		want  bool
	}{
		{"删除", neighMAC650, 0, true},
		{"无 MAC 的删除", "", 0, true},
		{"解析失败", neighMAC650, nudFailed, true},
		{"解析未完成", "", nudIncomplete, true},
		{"普通 STALE", neighMAC650, nudStale, false},
		{"无规则设备", "aa:bb:cc:dd:ee:09", nudFailed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := neighFilter650(t)
			f.syncQueue(v6Debounce, func(v6SyncBatch) { t.Fatal("不应直接执行脚本") })
			f.uptime = func() time.Duration { return 1298 * time.Second }
			ev := neighEvent650(neighMAC650, "2408:1::5", nudReachable)
			if f.Handle(ev) != ev.MAC {
				t.Fatal("受管新地址未触发")
			}
			if f.Handle(neighEvent650(tc.mac, "2408:1::5", tc.state)) != "" {
				t.Fatal("状态变化不应立即触发同步")
			}
			d := f.reviewDelay()
			if tc.want && d != 2*time.Second || !tc.want && d >= 0 {
				t.Fatalf("到期时间差 %v", d)
			}
			if tc.want && (f.Handle(ev) != ev.MAC || f.reviewDelay() >= 0) {
				t.Fatal("地址重现未撤销旧任务或未触发正常同步")
			}
		})
	}
}

func TestV6NeighReviewBatch650(t *testing.T) {
	t.Setenv("HNC_V6_GRACE", "300")
	synctest.Test(t, func(t *testing.T) {
		f, _ := neighFilter650(t)
		got := make(chan v6SyncBatch, 4)
		q := f.syncQueue(v6Debounce, func(b v6SyncBatch) { got <- b })
		stop := make(chan struct{})
		defer close(stop)
		go q.Loop(stop)
		for _, addr := range []string{"2408:1::5", "2408:1::6", "2408:1::7"} {
			f.Handle(neighEvent650(neighMAC650, addr, nudFailed))
		}
		f.Handle(neighEvent650(neighOther650, "2408:1::8", 0))
		time.Sleep(time.Second)
		f.Handle(neighEvent650(neighMAC650, "2408:1::5", 0))
		time.Sleep(time.Second + v6Debounce - time.Nanosecond)
		synctest.Wait()
		if len(got) != 0 {
			t.Fatalf("提前执行 %+v", <-got)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if len(got) != 1 {
			t.Fatalf("第一批执行次数 %d", len(got))
		}
		first := <-got
		if first.full || !slices.Equal(first.macs, []string{neighMAC650, neighOther650}) ||
			first.session != "1797218550000000000" || len(first.owners) != 2 {
			t.Fatalf("到期任务未按 MAC 合并 %+v", first)
		}
		if d := f.reviewDelay(); d != 2500*time.Millisecond {
			t.Fatalf("另一地址的到期任务丢失 %v", d)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if len(got) != 1 || !slices.Equal((<-got).macs, []string{neighMAC650}) || f.reviewDelay() >= 0 {
			t.Fatal("第二批或空闲状态异常")
		}
	})
}

func TestV6NeighReviewInvalidation650(t *testing.T) {
	t.Setenv("HNC_V6_GRACE", "300")
	for _, mode := range []string{"会话更新", "热点关闭", "接口换代", "上行换代", "标记更新", "快照消失", "快照已刷新", "丢事件", "重新出现", "停止监听"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, set := neighFilter650(t)
				var got []v6SyncBatch
				q := f.syncQueue(v6Debounce, func(b v6SyncBatch) { got = append(got, b) })
				stop, done := make(chan struct{}), make(chan struct{})
				go func() { defer close(done); q.Loop(stop) }()
				f.Handle(neighEvent650(neighMAC650, "2408:1::5", 0))
				if f.reviewDelay() != 2*time.Second {
					t.Fatal("没有登记到期任务")
				}
				// 到期后的合并窗口内换代或恢复，仍必须拦下旧任务。
				time.Sleep(2*time.Second + time.Millisecond)
				synctest.Wait()
				path := filepath.Join(f.hncDir, "run", "v6", neighMAC650)
				switch mode {
				case "会话更新":
					set("ready", neighSession650+1)
				case "热点关闭":
					writeFile(t, filepath.Join(f.hncDir, "run", "hnc_state"), "PENDING\n")
				case "接口换代":
					f.mu.Lock()
					f.ifindexFn = func(string) int { return 12 }
					f.mu.Unlock()
				case "上行换代":
					f.mu.Lock()
					f.ifindexFn = func(name string) int {
						if name == "wlan2" {
							return 5
						}
						return 9
					}
					f.mu.Unlock()
				case "标记更新":
					writeFile(t, path, "#hnc_v6 iface=wlan2 mark=9 ing=1 ifindex=5 ifbindex=6\n2408:1::5 1000\n")
				case "快照消失":
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				case "快照已刷新":
					writeFile(t, path, neighHeader650+"\n2408:1::5 1299\n")
				case "丢事件":
					f.ResetKnown()
				case "重新出现":
					f.Handle(neighEvent650(neighMAC650, "2408:1::5", nudStale))
				case "停止监听":
					close(stop)
					<-done
				}
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				if mode != "停止监听" {
					close(stop)
					<-done
				}
				if len(got) != 0 || f.reviewDelay() >= 0 {
					t.Fatalf("仍有旧任务 %+v", got)
				}
			})
		})
	}
}

func TestV6NeighReviewIdle650(t *testing.T) {
	t.Setenv("HNC_V6_GRACE", "300")
	synctest.Test(t, func(t *testing.T) {
		f, _ := neighFilter650(t)
		var reads atomic.Int32
		clock := f.uptime
		f.uptime = func() time.Duration { reads.Add(1); return clock() }
		got := make(chan v6SyncBatch, 4)
		q := f.syncQueue(v6Debounce, func(b v6SyncBatch) { got <- b })
		stop := make(chan struct{})
		defer close(stop)
		go q.Loop(stop)
		f.Handle(neighEvent650(neighMAC650, "2408:1::5", 0))
		synctest.Wait()
		activityPublish(Activity{Known: true, HotspotActive: true})
		synctest.Wait()
		before := reads.Load()
		time.Sleep(time.Hour)
		synctest.Wait()
		if reads.Load() != before || len(got) != 0 {
			t.Fatalf("空闲时仍在唤醒，读时钟 %d/%d，批次数 %d", reads.Load(), before, len(got))
		}
		activityPublish(Activity{Known: true, HotspotActive: true, ClientsOnline: 1})
		time.Sleep(v6Debounce)
		synctest.Wait()
		if len(got) != 1 || !slices.Equal((<-got).macs, []string{neighMAC650}) {
			t.Fatal("恢复后未复核到期任务")
		}
		before = reads.Load()
		time.Sleep(time.Hour)
		synctest.Wait()
		if reads.Load() != before || len(got) != 0 {
			t.Fatal("空队列仍定期唤醒")
		}
	})
}

func TestV6NeighReviewSerial650(t *testing.T) {
	t.Setenv("HNC_V6_GRACE", "300")
	synctest.Test(t, func(t *testing.T) {
		f, _ := neighFilter650(t)
		got := make(chan v6SyncBatch, 4)
		release := make(chan struct{})
		q := f.syncQueue(v6Debounce, func(b v6SyncBatch) {
			got <- b
			<-release
		})
		stop := make(chan struct{})
		defer close(stop)
		go q.Loop(stop)
		q.Add(neighOther650)
		time.Sleep(time.Second)
		f.Handle(neighEvent650(neighMAC650, "2408:1::5", 0))
		f.Handle(neighEvent650(neighMAC650, "2408:1::6", 0))
		q.Add(neighOther650)
		time.Sleep(4 * time.Second)
		synctest.Wait()
		close(release)
		if len(got) != 1 || !slices.Equal((<-got).macs, []string{neighOther650}) {
			t.Fatal("第一批未结束就并行执行了复核")
		}
		time.Sleep(v6Debounce)
		synctest.Wait()
		if len(got) != 1 {
			t.Fatalf("等待中的第二批执行次数 %d", len(got))
		}
		next := <-got
		if !slices.Equal(next.macs, []string{neighMAC650, neighOther650}) ||
			!slices.Equal(next.owners, []string{neighMAC650 + " " + neighHeader650}) {
			t.Fatalf("执行期间的到期项应合并到下一批 %+v", next)
		}
	})
}

func TestV6NeighReviewEvidence650(t *testing.T) {
	for _, tc := range []struct {
		name, header, grace, row string
		want                     time.Duration
	}{
		{"纯上行", "#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=0 ifbindex=6 apindex=5", "310", "2408:1::5 1000", 12 * time.Second},
		{"无宽限", neighHeader650, "0", "2408:1::5 1000", 0},
		{"同一地址多种写法", neighHeader650, "300", "2408:1::5 999\n2408:0001::5 1000", 2 * time.Second},
		{"未受管地址", neighHeader650, "300", "2408:1::6 1000", -1},
		{"同接口前代快照", neighHeader650, "300", "2408:1::5 1000", -1},
		{"未标代次", "#hnc_v6 iface=wlan2 mark=5 ing=1", "300", "2408:1::5 1000", -1},
		{"其他热点", "#hnc_v6 iface=wlan1 mark=5 ing=1 ifindex=5 ifbindex=6", "300", "2408:1::5 1000", -1},
		{"缺失热点口代次", "#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=0 ifbindex=6", "300", "2408:1::5 1000", -1},
		{"无效宽限", neighHeader650, "invalid", "2408:1::5 1000", -1},
		{"缺失时间", neighHeader650, "300", "2408:1::5", -1},
		{"未来时间", neighHeader650, "300", "2408:1::5 1300", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HNC_V6_GRACE", tc.grace)
			f, _ := neighFilter650(t)
			f.uptime = func() time.Duration { return 1298 * time.Second }
			f.syncQueue(v6Debounce, func(v6SyncBatch) { t.Fatal("不得直接执行") })
			ns := int64(neighSession650) + int64(time.Second)
			if tc.name == "同接口前代快照" {
				ns = neighSession650 - int64(time.Second)
			}
			neighSnapshot650(t, f.hncDir, neighMAC650, tc.header+"\n"+tc.row+"\n", ns)
			ev := neighEvent650(neighMAC650, "2408:1::5", 0)
			ev.Ifindex = 4
			f.Handle(ev)
			if f.reviewDelay() >= 0 {
				t.Fatal("混入其他接口")
			}
			ev.Ifindex = 5
			f.Handle(ev)
			if d := f.reviewDelay(); d != tc.want {
				t.Fatalf("宽限剩余 %v，期望 %v", d, tc.want)
			}
		})
	}
}

// 只启动测试目录内的记录桩，确认真实命令入口透传同一会话和宽限。
// 脚本阻塞期间停止监听，必须及时退出并且不再发布旧订阅状态。
func TestV6NeighReviewCommand650(t *testing.T) {
	t.Setenv("HNC_V6_GRACE", "12")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "bin", "v6_sync.sh"), `printf '%s\n' "$*" "$HNC_V6_GRACE" "$HNC_V6_RECHECK_SESSION" "$HNC_V6_RECHECK" > "$HNC_DIR/observed"
exec sleep 30
`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	b := v6SyncBatch{macs: []string{neighMAC650}, session: "1797218550000000000", owners: []string{neighMAC650 + " " + neighHeader650}}
	go func() { defer close(done); runV6SyncScript(ctx, dir, b) }()
	want := strings.Join([]string{"sync_macs " + neighMAC650, "12", b.session, b.owners[0], ""}, "\n")
	until := time.Now().Add(3 * time.Second)
	for {
		raw, err := os.ReadFile(filepath.Join(dir, "observed"))
		if err == nil && string(raw) == want {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("脚本记录不符 %q，%v", raw, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("停止订阅后脚本仍未退出")
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "v6_neigh.json")); !os.IsNotExist(err) {
		t.Fatalf("退出后仍发布脚本结果 %v", err)
	}
}
