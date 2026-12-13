package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
)

func TestCaptureSampleDeadline(t *testing.T) {
	active := activity.Snapshot{OK: true, Hotspot: true, Clients: 1, Level: activity.LevelActive}
	idle := activity.Snapshot{OK: true, Hotspot: true, Level: activity.LevelNoClients}
	off := activity.Snapshot{OK: true, Level: activity.LevelHotspotOff}
	unknown := activity.Snapshot{}
	type transition struct {
		at   int
		hint activity.Snapshot
	}
	for _, test := range []struct {
		name  string
		start activity.Snapshot
		hints []transition
		want  int
	}{
		{"reconnect", idle, []transition{{11, active}}, 11},
		{"early reconnect", idle, []transition{{1, active}}, 5},
		{"late reconnect", idle, []transition{{29, active}}, 29},
		{"stale evidence", idle, []transition{{7, unknown}}, 7},
		{"idle heartbeat", idle, []transition{{2, idle}, {12, idle}, {29, idle}}, 30},
		{"shutdown while idle", idle, []transition{{9, off}, {16, off}}, 30},
		{"short interval stays bounded", active, []transition{{1, active}, {3, off}, {4, idle}}, 5},
		{"no notifications", idle, nil, 30},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				wake := make(chan struct{}, 1)
				done := make(chan time.Duration, 1)
				s := test.start
				go func() {
					if waitCaptureSample(t.Context(), wake, func() activity.Snapshot { return s }) {
						done <- time.Since(start)
					}
					close(done)
				}()
				synctest.Wait()
				for _, event := range test.hints {
					time.Sleep(time.Duration(event.at)*time.Second - time.Since(start))
					s = event.hint
					select {
					case wake <- struct{}{}:
					default:
					}
					synctest.Wait()
				}
				if got, ok := <-done; !ok || got != time.Duration(test.want)*time.Second {
					t.Fatalf("got sample at %s (ready %t), want %ds", got, ok, test.want)
				}
			})
		})
	}
}
func TestCaptureSampleCancelAndReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		idle := activity.Snapshot{OK: true, Hotspot: true, Level: activity.LevelNoClients}
		wake := make(chan struct{}, 1)
		done := make(chan bool, 1)
		go func() {
			done <- waitCaptureSample(ctx, wake, func() activity.Snapshot { return idle })
		}()
		synctest.Wait()
		time.Sleep(11 * time.Second)
		cancel()
		select {
		case wake <- struct{}{}:
		default:
		}
		if <-done {
			t.Fatal("retired capture requested a sample")
		}
		start := time.Now()
		if !waitCaptureSample(t.Context(), wake, func() activity.Snapshot { return idle }) || time.Since(start) != 30*time.Second {
			t.Fatal("old signal changed the new idle deadline")
		}
	})
}

func TestCaptureSampleWakeDuringFirstRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		idle := activity.Snapshot{OK: true, Hotspot: true, Level: activity.LevelNoClients}
		active := activity.Snapshot{OK: true, Hotspot: true, Clients: 1, Level: activity.LevelActive}
		wake := make(chan struct{}, 1)
		burst := func() {
			for range 3 {
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}

		// 首次读取尚未返回旧档位时设备上线，通知已在计时器创建前合并。
		start := time.Now()
		go func() {
			time.Sleep(time.Second)
			burst()
		}()
		first := true
		read := func() activity.Snapshot {
			if first {
				first = false
				time.Sleep(2 * time.Second)
				return idle
			}
			return active
		}
		if !waitCaptureSample(t.Context(), wake, read) || time.Since(start) != 5*time.Second {
			t.Fatalf("首次读取期间的上线通知应将采样提前至第 5 秒，实际 %s", time.Since(start))
		}

		// 发布期间又收到重复提示。下一轮已空闲，仍应从发布完成时起等待整段空闲周期。
		burst()
		time.Sleep(time.Second)
		published := time.Now()
		if !waitCaptureSample(t.Context(), wake, func() activity.Snapshot { return idle }) || time.Since(published) != 30*time.Second {
			t.Fatalf("重复通知改变了空闲周期，实际 %s", time.Since(published))
		}
	})
}
