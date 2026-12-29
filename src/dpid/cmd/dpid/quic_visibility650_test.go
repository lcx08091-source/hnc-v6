package main

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
)

// 只投递已有事件类型，不打开采集套接字。用虚拟时钟跨过实际采样和同口重绑。
func TestHotspotQUICHandshakes650(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := fakeLiveAP(t)
		rebindCheckTickEvery = time.Hour
		sw := output.NewWriter(filepath.Join(cfg.RunDir, stateFileName), "test")
		rebind := make(chan struct{})
		var self liveCap
		attempt := 0
		openCaptureFn = func(opts capture.Options) (captureRunner, error) {
			attempt++
			first := attempt == 1
			// 进程级诊断计数即使很大，也不能当成本次绑定的事件数。
			h := &fakeCaptureHandle{iface: opts.Iface, ifindex: 9,
				stats: capture.Stats{Packets: 2, TLSEvents: 1, FlowEvents: 1, QUICSNI: 70, GQUICSNI: 30}}
			if first {
				h.stats.Packets += 2
				h.stats.TLSEvents += 2
			}
			h.runFn = func(ctx context.Context, emit func(capture.Event)) error {
				src, dst := net.ParseIP("192.168.43.10"), net.ParseIP("192.0.2.2")
				ev := capture.Event{
					Kind: capture.EventFlow, Time: time.Now(), IsUDP: true, Bytes: 100,
					SrcIP: src, DstIP: dst, ClientIP: src, RemoteIP: dst, SrcPort: 40001, DstPort: 443,
				}
				emit(ev)
				ev.Kind, ev.IsUDP, ev.TLS.SNI = capture.EventTLSClientHello, false, "example.test"
				emit(ev)
				ev.IsUDP, ev.TLS.IsQUIC = true, true
				dispatchSelfCaptureEvent(ev, &self, nil, nil, nil)
				if first {
					emit(ev)
					emit(ev)
					select {
					case <-rebind:
						return capture.ErrRebound
					case <-ctx.Done():
						return nil
					}
				}
				<-ctx.Done()
				return nil
			}
			return h, nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- runCapture(ctx, cfg, probe.Result{APIface: cfg.Iface}, sw, nil, output.NewIPNameTable(), nil, nil, nil, nil)
		}()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()
		for i, want := range []uint64{2, 0} {
			synctest.Wait()
			if i == 1 {
				close(rebind)
				time.Sleep(time.Second)
			}
			time.Sleep(5 * time.Second)
			synctest.Wait()
			state := blockedCaptureState(t, cfg.RunDir)
			if !state.CaptureAvailable || state.Stats.QUICHandshakes != want || state.Stats.TLSEvents != 1+want || self.tlsEvents.Load() != uint64(i+1) {
				t.Fatalf("第 %d 次绑定，期望热点 QUIC 握手 %d，得到 %+v，本机 TLS %d", i+1, want, state.Stats, self.tlsEvents.Load())
			}
		}
	})
}
