package main

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
)

func TestSelfEventBurst650(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run := filepath.Join(t.TempDir(), "run")
		if err := os.Mkdir(run, 0700); err != nil {
			t.Fatal(err)
		}
		flag, poke := filepath.Join(run, "self_capture.enabled"), filepath.Join(run, "self_studio.poke")
		write := func(path string) {
			t.Helper()
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		events := newSelfEvents()
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		defer func() { cancel(); wg.Wait() }()
		var scans atomic.Int32
		agg := output.NewSelfAttribAggregator("")
		wg.Go(func() {
			runSelfCaptures(ctx, Config{RunDir: run}, agg, nil, nil, events, func() ([]capture.SelfIfaceCandidate, error) {
				scans.Add(1)
				return nil, nil
			}, nil)
		})
		synctest.Wait()
		write(flag)
		for range 64 {
			events.signal(selfConfig)
			events.signal(selfRules)
		}
		synctest.Wait()
		if scans.Load() != 1 || labelSamples.Load() == nil {
			t.Fatalf("重复通知枚举网卡 %d 次，样本工厂运行 %v", scans.Load(), labelSamples.Load() != nil)
		}
		write(poke)
		for range 64 {
			events.signal(selfStudio)
		}
		synctest.Wait()
		if _, err := os.Lstat(poke); !os.IsNotExist(err) || scans.Load() != 1 {
			t.Fatalf("工作台同步未完成或重复枚举 %v，次数 %d", err, scans.Load())
		}
		if err := os.Remove(flag); err != nil {
			t.Fatal(err)
		}
		events.signal(selfConfig)
		synctest.Wait()
		if labelSamples.Load() != nil || scans.Load() != 1 {
			t.Fatal("授权撤销后采集仍在运行")
		}
		write(flag)
		time.Sleep(3 * selfRescanInterval)
		synctest.Wait()
		if scans.Load() != 1 || labelSamples.Load() != nil {
			t.Fatal("待机时仍有常驻轮询")
		}
		events.signal(selfCheck)
		synctest.Wait()
		if scans.Load() != 2 || labelSamples.Load() == nil {
			t.Fatal("恢复监听后没有补查最新授权")
		}
		time.Sleep(selfRescanInterval)
		synctest.Wait()
		if scans.Load() != 3 {
			t.Fatal("开启采集后未恢复接口复查")
		}
		now := time.Now()
		cancel()
		wg.Wait()
		if !time.Now().Equal(now) || labelSamples.Load() != nil {
			t.Fatal("退出仍需等待定时器或遗留样本工厂")
		}
	})
}

func TestSelfEventsDuringConsumption650(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run := filepath.Join(t.TempDir(), "run")
		if err := os.Mkdir(run, 0700); err != nil {
			t.Fatal(err)
		}
		poke := filepath.Join(run, "self_studio.poke")
		flag := filepath.Join(run, "self_capture.enabled")
		if err := os.WriteFile(flag, nil, 0600); err != nil {
			t.Fatal(err)
		}
		events := newSelfEvents()
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		defer func() { cancel(); wg.Wait() }()
		var processed []string
		agg := output.NewSelfAttribAggregator("")
		wg.Go(func() {
			runSelfCaptures(ctx, Config{RunDir: run}, agg, nil, nil, events, func() ([]capture.SelfIfaceCandidate, error) {
				return nil, nil
			}, func() {
				if _, err := os.Lstat(poke); os.IsNotExist(err) {
					return
				}
				if labelSamples.Load() != nil {
					t.Error("工作台请求先于撤销授权处理")
				}
				// 每轮请求在发布状态之后才确认。第一轮尚未确认时替换文件。
				body, err := os.ReadFile(poke)
				if err != nil {
					t.Error(err)
					return
				}
				processed = append(processed, string(body))
				if len(processed) == 1 {
					if err := atomicWriteString(poke, "second"); err != nil {
						t.Error(err)
						return
					}
					events.signal(selfStudio)
				}
			})
		})
		synctest.Wait()
		holder := labelSamples.Load()
		if holder == nil {
			t.Fatal("已授权时未启用样本工厂")
		}
		if err := os.Remove(flag); err != nil {
			t.Fatal(err)
		}
		if err := atomicWriteString(poke, "first"); err != nil {
			t.Fatal(err)
		}
		events.signal(selfConfig | selfStudio | selfRules)
		synctest.Wait()
		if len(processed) != 2 || processed[0] != "first" || processed[1] != "second" {
			t.Fatalf("处理中更新的工作台请求丢失 %v", processed)
		}
		if _, err := os.Lstat(poke); !os.IsNotExist(err) {
			t.Fatalf("工作台请求未确认 %v", err)
		}
		select {
		case <-holder.done:
		default:
			t.Fatal("撤销授权后样本写入器未退出")
		}
	})
}

func TestSelfEventsDispatch650(t *testing.T) {
	events := newSelfEvents()
	var wakes int
	w := runDirWatch{selfEvents: events, onSelf: func() { wakes++ }, onWake: func() {}}
	var batch []byte
	for range 32 {
		for _, name := range []string{"self_capture.enabled", "self_attrib.enabled", "self_runtime.json", "self_studio.poke", "dpi_fp_compiled.json", "dpi_rules.reload"} {
			var ev [syscall.SizeofInotifyEvent + 32]byte
			binary.LittleEndian.PutUint32(ev[4:], syscall.IN_MOVED_TO)
			binary.LittleEndian.PutUint32(ev[12:], 32)
			copy(ev[syscall.SizeofInotifyEvent:], name)
			batch = append(batch, ev[:]...)
		}
	}
	if err := w.dispatch(batch); err != nil || wakes != 1 || len(events.wake) != 1 {
		t.Fatalf("重复通知未合并 %v，唤醒 %d / %d", err, wakes, len(events.wake))
	}
	<-events.wake
	// 在取出唤醒后、消费位图前发生溢出，应并入同一轮。
	var overflow [syscall.SizeofInotifyEvent]byte
	binary.LittleEndian.PutUint32(overflow[4:], syscall.IN_Q_OVERFLOW)
	if err := w.dispatch(overflow[:]); err != nil {
		t.Fatal(err)
	}
	if got := events.take(); got != selfCheck|selfConfig|selfStudio|selfRules || len(events.wake) != 0 {
		t.Fatalf("丢失通知类别或残留唤醒 %b / %d", got, len(events.wake))
	}
}

type selfOpeningHandle650 struct {
	fakeCaptureHandle
	closed bool
}

func (h *selfOpeningHandle650) Close() { h.closed = true }

func TestSelfRevokeWhileOpening650(t *testing.T) {
	cfg := fakeLiveAP(t)
	flag := filepath.Join(cfg.RunDir, "self_capture.enabled")
	if err := os.WriteFile(flag, nil, 0600); err != nil {
		t.Fatal(err)
	}
	h := new(selfOpeningHandle650)
	h.runFn = func(context.Context, func(capture.Event)) error {
		t.Fatal("撤销授权后启动了采集")
		return nil
	}
	openCaptureFn = func(capture.Options) (captureRunner, error) {
		return h, os.Remove(flag)
	}
	lc := &liveCap{iface: "synthetic", done: make(chan struct{})}
	runOneSelfCapture(context.Background(), cfg, lc, nil, nil, nil)
	if !h.closed || lc.opened.Load() {
		t.Fatal("停止后仍持有打开的采集句柄")
	}
}
