package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/leakguard"
	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
)

type lifecycleHandle struct {
	fakeCaptureHandle
	closes int
}

func (h *lifecycleHandle) Close() { h.closes++ }

// 在同一次运行中经历无接口、打开失败、短连接掉线、稳定运行后掉线、
// 热切换和取消。检查对外状态、重开时刻及旧句柄是否在下一次打开前释放。
func TestCaptureRetryLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := fakeLiveAP(t)
		rebindCheckTickEvery = time.Hour
		writeAPOff(t, cfg)
		armCrashFlag(cfg.RunDir)
		pr := probe.Result{APIface: cfg.Iface, TLSReassembly: true, IPv6Capture: true, OffloadHint: true}
		sw := output.NewWriter(filepath.Join(cfg.RunDir, stateFileName), "test")
		leaks := leakguard.NewEngine(cfg.RunDir)
		defer leaks.Close()

		var opens atomic.Int32
		var last *lifecycleHandle
		openCaptureFn = func(opts capture.Options) (captureRunner, error) {
			if last != nil && last.closes != 1 {
				t.Errorf("第 %d 次打开后关闭 %d 次", opens.Load(), last.closes)
			}
			attempt := opens.Add(1)
			if attempt == 1 {
				return nil, syscall.ENETDOWN
			}
			last = &lifecycleHandle{fakeCaptureHandle: fakeCaptureHandle{iface: opts.Iface, ifindex: 9}}
			last.runFn = func(ctx context.Context, _ func(capture.Event)) error {
				switch attempt {
				case 2:
					return syscall.ENETRESET
				case 3:
					select {
					case <-ctx.Done():
						return nil
					case <-time.After(30 * time.Second):
						return syscall.ENXIO
					}
				case 4:
					return capture.ErrRebound
				}
				<-ctx.Done()
				return nil
			}
			return last, nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		wake := newWakeSignal()
		go func() {
			done <- runCapture(ctx, cfg, pr, sw, nil, output.NewIPNameTable(), leaks, nil, wake, nil)
		}()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if last != nil && last.closes != 1 {
				t.Errorf("末次句柄关闭 %d 次", last.closes)
			}
		}()

		checkOutage := func(iface, reason string) {
			t.Helper()
			synctest.Wait()
			s := blockedCaptureState(t, cfg.RunDir)
			if s.Mode != "blind" || s.Interface != iface || s.BlindReason != reason || !s.TLSReassembly || !s.OffloadHint || !s.IPv6Capture {
				t.Fatalf("未正确发布中断，mode=%q iface=%q reason=%q", s.Mode, s.Interface, s.BlindReason)
			}
			recoveryAbsent620(t, filepath.Join(cfg.RunDir, crashFlagFile))
		}
		waitForOpen := func(want int32, delay time.Duration) {
			t.Helper()
			time.Sleep(delay - time.Nanosecond)
			synctest.Wait()
			if got := opens.Load(); got != want-1 {
				t.Fatalf("%v 前已有 %d 次打开，预期 %d", delay, got, want-1)
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			if got := opens.Load(); got != want {
				t.Fatalf("等待 %v 后打开 %d 次，预期 %d", delay, got, want)
			}
		}
		checkOutage("", "no hotspot iface detected")
		time.Sleep(time.Second)
		if err := os.Remove(filepath.Join(cfg.RunDir, activity.FileName)); err != nil {
			t.Fatal(err)
		}
		actReader.Invalidate()
		wake.notify()
		checkOutage(cfg.Iface, "interface down/rebind retry: "+syscall.ENETDOWN.Error())
		waitForOpen(2, 2*time.Second)
		checkOutage(cfg.Iface, "interface down/rebind retry: "+syscall.ENETRESET.Error())
		waitForOpen(3, 4*time.Second)
		time.Sleep(30 * time.Second)
		checkOutage(cfg.Iface, "interface down/rebind retry: "+syscall.ENXIO.Error())
		waitForOpen(4, 2*time.Second)
		waitForOpen(5, 100*time.Millisecond)
		if got := blockedCaptureState(t, cfg.RunDir); got.Mode != "ok" || got.Interface != cfg.Iface {
			t.Fatalf("重绑后 mode=%q iface=%q", got.Mode, got.Interface)
		}
	})
}

func TestCaptureStopReasons(t *testing.T) {
	for _, tc := range []struct {
		name            string
		openErr, runErr error
		want            string
	}{
		{"open", syscall.EPERM, nil, "open capture: " + syscall.EPERM.Error()},
		{"read", nil, syscall.EIO, syscall.EIO.Error()},
		{"unexpected", nil, nil, "capture stopped unexpectedly"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fakeLiveAP(t)
			sw := output.NewWriter(filepath.Join(cfg.RunDir, stateFileName), "test")
			h := &lifecycleHandle{fakeCaptureHandle: fakeCaptureHandle{iface: cfg.Iface, ifindex: 9}}
			h.runFn = func(context.Context, func(capture.Event)) error { return tc.runErr }
			openCaptureFn = func(capture.Options) (captureRunner, error) {
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return h, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := runCapture(ctx, cfg, probe.Result{APIface: cfg.Iface}, sw, nil, nil, nil, nil, nil, nil)
			if err == nil || err.Error() != tc.want || tc.openErr != nil && !errors.Is(err, tc.openErr) || tc.runErr != nil && !errors.Is(err, tc.runErr) {
				t.Fatalf("停止原因 %v，预期 %s", err, tc.want)
			}
			if tc.openErr == nil && h.closes != 1 {
				t.Fatalf("句柄关闭 %d 次", h.closes)
			}
		})
	}
}
