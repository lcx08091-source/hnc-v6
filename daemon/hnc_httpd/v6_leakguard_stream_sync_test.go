package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	lg "hnc.io/dpid/leakguard"
)

// 让 SSE 自己的巡检读到整批事件。生产者和消费者此时是同一协程，不能依赖并发腾出队列空间。
func TestLeakGuardStreamCatchup(t *testing.T) {
	for _, n := range []int{64, 65} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			dir := t.TempDir()
			for _, d := range []string{"run", "data"} {
				if err := os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Test(t, func(t *testing.T) {
				s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
				eng := newLeakGuardEngine(s)
				eng.emitNotify = nil
				v6Registry.Store(s, &v6ServerState{leakGuard: eng})
				defer v6Registry.Delete(s)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				eng.activityHook = func() (<-chan struct{}, Activity, bool) {
					return nil, Activity{Known: true, HotspotActive: true, ClientsOnline: 1, WebUIActive: true}, false
				}
				go eng.runLoop(ctx.Done())
				stream := httptest.NewRecorder()
				go s.apiLeakGuardStream(stream, httptest.NewRequest("GET", "/api/leakguard/stream", nil).WithContext(ctx))
				synctest.Wait()
				if !eng.IsTickerActive() || eng.effectivePollInterval() != 3*time.Second || !strings.Contains(stream.Body.String(), "event: ready") {
					t.Fatal("事件流或后台巡检未启动")
				}
				rows := make([]lg.LeakEvent, 0, n*2)
				appendBatch := func() {
					for range n {
						i := len(rows) + 1
						rows = append(rows, lg.LeakEvent{ID: fmt.Sprint(i), Ts: 1798502400 + int64(i), Origin: "hotspot", MAC: "02:00:00:11:22:33", DstHost: fmt.Sprintf("batch-%d.example.test", i), LeakType: "PLAINTEXT", HitCount: 1})
					}
				}
				var last uint64
				var offset int
				writeAndPoll := func(want int) []LeakEvent {
					t.Helper()
					err := lg.WriteEvents(filepath.Join(dir, "run"), lg.EventsSnapshot{Enabled: true, Capacity: 300, Events: rows})
					if err != nil {
						t.Fatal(err)
					}
					// 用相同的文件时间模拟低精度文件系统，1 次变 7 次不会改变快照长度。
					stamp := time.Unix(1798502400, 0)
					if err = os.Chtimes(eng.dpidEventsPath(), stamp, stamp); err != nil {
						t.Fatal(err)
					}
					time.Sleep(1501 * time.Millisecond)
					synctest.Wait()
					data := stream.Body.String()[offset:]
					offset = stream.Body.Len()
					var batch []LeakEvent
					for _, part := range strings.Split(data, "event: leak\ndata: ")[1:] {
						var row struct {
							LeakEvent
							Epoch    string `json:"events_epoch"`
							Revision uint64 `json:"events_revision"`
						}
						if err = json.Unmarshal([]byte(strings.SplitN(part, "\n", 2)[0]), &row); err != nil {
							t.Fatal(err)
						}
						if row.Epoch == "" || row.Revision <= last {
							t.Fatal("缺少新事件版本")
						}
						batch = append(batch, row.LeakEvent)
					}
					if len(batch) != want {
						t.Errorf("本批收到 %d 条，期待 %d 条", len(batch), want)
					}
					ends := strings.Split(data, "event: revision\ndata: ")[1:]
					if want == 0 {
						if len(ends) != 0 {
							t.Fatal("重复快照发出了多余批次")
						}
					} else {
						var end struct {
							Previous uint64 `json:"previous_revision"`
							Revision uint64 `json:"events_revision"`
							Updates  int    `json:"updates"`
							Count    int    `json:"buffered_events"`
						}
						if len(ends) != 1 || json.Unmarshal([]byte(strings.SplitN(ends[0], "\n", 2)[0]), &end) != nil ||
							end.Previous != last || end.Revision <= last || end.Updates != want || end.Count != len(rows) {
							t.Fatal("批次结束帧与窗口不一致", end)
						}
						last = end.Revision
					}
					return batch
				}
				sent := map[string]int64{}
				for range 2 {
					appendBatch()
					for _, ev := range writeAndPoll(n) {
						if _, ok := sent[ev.ID]; ok {
							t.Fatal("重复推送", ev.ID)
						}
						sent[ev.ID] = ev.HitCount
					}
				}
				before := eng.summary()
				rows[0].HitCount = 7
				for _, ev := range writeAndPoll(1) {
					if ev.ID != rows[0].ID || ev.HitCount != 7 {
						t.Fatal("更新帧错误", ev)
					}
					sent[ev.ID] = ev.HitCount
				}
				writeAndPoll(0)
				full, summary := eng.snapshotPayload(), eng.summary()
				for _, ev := range full["events"].([]LeakEvent) {
					if sent[ev.ID] != ev.HitCount {
						t.Errorf("事件 %s 的推送次数 %d，GET 为 %d", ev.ID, sent[ev.ID], ev.HitCount)
					}
				}
				for _, key := range []string{"events_epoch", "events_revision", "clear_seq", "window_hits"} {
					if full[key] == nil || full[key] != summary[key] {
						t.Errorf("摘要与明细字段 %s 不一致或缺失", key)
					}
				}
				if before["events_revision"] == summary["events_revision"] {
					t.Error("同 ID 增次后版本必须变化")
				}
				t.Logf("每批 %d，连续两批共 %d 个 ID，旧 ID 增至 %d 次", n, len(sent), sent[rows[0].ID])
				rec := httptest.NewRecorder()
				s.apiLeakGuardClear(rec, httptest.NewRequest("POST", "/api/leakguard/clear", nil))
				synctest.Wait()
				cleared := eng.summary()
				if rec.Code != 200 || cleared["clear_seq"] == full["clear_seq"] || cleared["events_revision"] == full["events_revision"] ||
					!strings.Contains(stream.Body.String()[offset:], "event: revision") {
					t.Error("清空后缺少新代次或通知")
				}
				cancel()
				synctest.Wait()
			})
		})
	}
}
