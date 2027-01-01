package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/bytestats"
	"hnc.io/dpid/output"
)

type recoverByteSource struct {
	samples, closed atomic.Int32
	failed          atomic.Bool
}

func (s *recoverByteSource) Source() string { return "fixture" }
func (s *recoverByteSource) Close() error   { s.closed.Add(1); return nil }
func (s *recoverByteSource) Sample() (map[int]bytestats.ByteCounts, error) {
	n := s.samples.Add(1)
	if s.failed.Load() {
		return nil, errors.New("本次读取失败")
	}
	return map[int]bytestats.ByteCounts{10123: {RxBytes: uint64(8000 + 100*n)}}, nil
}

func TestByteSamplerSourceRecovery(t *testing.T) {
	for _, mode := range []string{"无源", "首帧失败"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				old := actReader
				actReader = activity.NewReader(t.TempDir())
				defer func() { actReader = old }()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				agg := output.NewSelfAttribAggregator(t.TempDir())
				agg.RecordSNI(10123, "sample.example", time.Now().Unix())
				var enabled, ready atomic.Bool
				ready.Store(mode == "首帧失败")
				ch := make(chan struct{}, 1)
				toggle := func(v bool) {
					enabled.Store(v)
					agg.SetEnabled(v, "")
					ch <- struct{}{}
					synctest.Wait()
				}
				s := &recoverByteSource{}
				s.failed.Store(ready.Load())
				var probes atomic.Int32
				go runByteSampler(ctx, agg, enabled.Load, ch, func(context.Context) bytestats.ByteSampler {
					probes.Add(1)
					if !ready.Load() {
						return &bytestats.NoneSampler{}
					}
					return s
				})
				synctest.Wait()
				toggle(true)
				if probes.Load() != 1 || agg.Snapshot().ByteSamplerSource != "" {
					t.Fatal("失败被当作有效采样")
				}
				s.failed.Store(false)
				ready.Store(true)
				synctest.Sleep(5 * time.Second)
				first := agg.Snapshot()
				if first.ByteSamplerSource != "fixture" || first.AppsByUID["10123"].RxBytesDelta != 0 {
					t.Fatalf("未自动恢复或首帧误算，探测 %d 次，采样 %d 次，来源 %q", probes.Load(), s.samples.Load(), first.ByteSamplerSource)
				}
				synctest.Sleep(5 * time.Second)
				if got := agg.Snapshot().AppsByUID["10123"].RxBytesDelta; got != 100 {
					t.Fatalf("恢复后增量 %d", got)
				}
				if (mode == "无源" && probes.Load() != 2) || (mode == "首帧失败" && probes.Load() != 1) {
					t.Fatalf("重复探测 %d", probes.Load())
				}
				toggle(false)
				p, n := probes.Load(), s.samples.Load()
				synctest.Sleep(3 * time.Minute)
				if s.closed.Load() != 1 || probes.Load() != p || s.samples.Load() != n {
					t.Fatal("关闭后仍在探测或采样")
				}
				ready.Store(false)
				toggle(true)
				synctest.Sleep(3 * time.Minute)
				// 立即探测一次，之后按 5、10、20、40、60、60 秒重试。
				if probes.Load()-p != 6 {
					t.Fatalf("180 秒退避期间探测 %d 次", probes.Load()-p)
				}
				toggle(false)
				p = probes.Load()
				synctest.Sleep(time.Minute)
				if probes.Load() != p {
					t.Fatal("关闭未取消重试")
				}
				toggle(true)
				cancel()
				synctest.Wait()
				synctest.Sleep(time.Minute)
				if probes.Load() != p+1 {
					t.Fatal("退出未取消重试")
				}
			})
		})
	}
}

func TestByteSamplerCancelsProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		agg := output.NewSelfAttribAggregator(t.TempDir())
		changed := make(chan struct{}, 1)
		active := true
		probes, ended := 0, 0
		go runByteSampler(ctx, agg, func() bool { return active }, changed, func(c context.Context) bytestats.ByteSampler {
			probes++
			<-c.Done()
			ended++
			return &bytestats.NoneSampler{}
		})
		changed <- struct{}{}
		synctest.Wait()
		active = false
		changed <- struct{}{}
		synctest.Wait()
		if probes != 1 || ended != 1 {
			t.Fatal("停采未取消在途探测")
		}
		active = true
		changed <- struct{}{}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if probes != 2 || ended != 2 {
			t.Fatal("退出未取消在途探测")
		}
	})
}

func TestByteSamplerWaitsForRetiringProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		changed := make(chan struct{}, 1)
		release := make(chan struct{})
		defer close(release)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started, stopping := 0, 0
		detect := func(ctx context.Context) bytestats.ByteSampler {
			started++
			<-ctx.Done()
			stopping++
			<-release
			return &bytestats.NoneSampler{}
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			runByteSampler(ctx, output.NewSelfAttribAggregator(""), func() bool { return true }, changed, detect)
		}()
		changed <- struct{}{}
		synctest.Wait()

		// 停用、启用合并成一条通知时，最终仍是启用态。
		changed <- struct{}{}
		synctest.Wait()
		if started != 1 || stopping != 1 {
			t.Fatalf("旧探测未回收，已启动 %d 次，收到取消 %d 次", started, stopping)
		}
		release <- struct{}{}
		synctest.Wait()
		if started != 2 {
			t.Fatal("旧探测回收后未重启")
		}

		close(changed)
		synctest.Wait()
		if stopping != 2 {
			t.Fatal("通知关闭后未取消最后一次探测")
		}
		select {
		case <-done:
			t.Fatal("最后一次探测未回收就退出")
		default:
		}
		release <- struct{}{}
		<-done
	})
}
