package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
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
	"hnc.io/dpid/shm"
)

// 从目录通知到真实共享帧。只替换与本测试无关的连接表读取，时间由虚拟时钟推进。
func TestShmActivityHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run := t.TempDir()
		reader := activity.NewReader(run)
		tracker := newSHMRuntimeTracker()
		notify := 0
		wake := func() { notify++; tracker.notifyStatus() }
		watch := runDirWatch{dir: run, reader: reader, onWake: wake, onShm: tracker.notifyStatus}
		update := func(clients int, ui, signal bool) {
			t.Helper()
			level := activity.LevelNoClients
			if clients > 0 {
				level = activity.LevelBackground
			}
			b, err := json.Marshal(map[string]any{"ts": time.Now().Unix(), "level": level, "hotspot_active": true, "clients_online": clients, "webui_active": ui, "screen_known": true, "screen_on": false})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(run, activity.FileName)
			if err := os.WriteFile(path+".next", b, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".next", path); err != nil {
				t.Fatal(err)
			}
			if signal {
				// 模拟其它循环先拿到客户数变化，目录通知仍须送到发布者。
				if clients > 0 {
					reader.Invalidate()
					if reader.Get().Clients != clients {
						t.Fatal("更新客户数失败")
					}
				}
				var event [32]byte
				binary.LittleEndian.PutUint32(event[4:], syscall.IN_MOVED_TO)
				binary.LittleEndian.PutUint32(event[12:], 16)
				copy(event[16:], activity.FileName)
				if err := watch.dispatch(event[:]); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
			}
		}
		update(0, false, false)
		ctx, cancel := context.WithCancel(context.Background())
		pub := shmPublisher{runDir: run}
		done := make(chan struct{})
		var scans atomic.Int32
		go func() {
			defer close(done)
			tracker.runPublisher(ctx, reader, func() {
				if !reader.Get().ShmShouldSleep() {
					scans.Add(1)
				}
				_, err := pub.flush(time.Now(), func(w *shm.Writer) error {
					slots, flows, _ := tracker.snapshot(time.Now().Unix(), reader.Get())
					return w.Write(shm.MonotonicNs(), flows, 0, slots)
				})
				if err != nil {
					t.Error(err)
				}
			}, wake)
		}()
		defer func() { cancel(); <-done; _ = pub.close() }()
		synctest.Wait()
		r, err := shm.OpenReader(run)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		seq := func() uint64 {
			t.Helper()
			synctest.Wait()
			s, err := r.Read()
			if err != nil {
				t.Fatal(err)
			}
			return s.Header.Seq
		}
		initial := seq()
		for _, d := range []time.Duration{time.Minute, 9 * time.Second, 10 * time.Second, time.Minute} {
			synctest.Sleep(d)
			update(0, false, true)
			if seq() != initial || scans.Load() != 0 || notify != 0 || !reader.Get().OK {
				t.Fatal("只保鲜时间戳仍唤醒写入", seq(), scans.Load(), notify)
			}
		}
		tracker.observePacket("02:55:01:02:03:04", "192.0.2.5", "203.0.113.1", false, 443, 80, true, time.Now().Unix())
		if seq() != initial+1 {
			t.Fatal("首包没有立即发布", seq())
		}
		synctest.Sleep(9 * time.Second)
		update(0, false, true)
		// 热点重绑或监听恢复可以与首包同时到达，不能提前清除首包，也不能延长保活。
		tracker.notifyStatus()
		if seq() != initial+1 || tracker.sleeping.Load() {
			t.Fatal("控制通知提前清除了首包")
		}
		synctest.Sleep(time.Second)
		if seq() != initial+2 || !tracker.sleeping.Load() {
			t.Fatal("心跳延长了首包后的保活", seq())
		}
		update(1, false, true)
		if seq() != initial+3 || scans.Load() != 1 {
			t.Fatal("客户加入未立即恢复", seq(), scans.Load())
		}
		synctest.Sleep(10 * time.Second)
		if seq() != initial+5 || scans.Load() != 3 {
			t.Fatal("后台节拍异常", seq(), scans.Load())
		}
		update(0, false, true)
		stopped := seq()
		synctest.Sleep(15 * time.Second)
		if seq() != stopped || !tracker.sleeping.Load() {
			t.Fatal("客户离开后未休眠", seq())
		}
		update(0, true, true)
		synctest.Sleep(time.Second)
		if seq() != stopped+2 || scans.Load() != 5 {
			t.Fatal("界面恢复未唤醒", seq(), scans.Load())
		}
		putIdleActivity(t, run, false)
		reader.Refresh()
		tracker.notifyStatus()
		off := seq()
		packet := func() {
			tracker.observePacket("02:55:01:02:03:04", "192.0.2.5", "203.0.113.1", false, 443, 80, true, time.Now().Unix())
		}
		packet()
		if seq() != off || !tracker.sleeping.Load() {
			t.Fatal("热点关闭后迟到的包使下次首包无法唤醒")
		}
		update(0, false, true)
		packet()
		if seq() != off+1 {
			t.Fatal("热点恢复后首包未唤醒")
		}
		t.Logf("心跳前后帧号 %d，首包、客户加入、界面恢复后帧号 %d，连接表采样 %d 次", initial, seq(), scans.Load())
	})
}

// 末帧截取后才到达的首包必须另发一帧，不能等下一包或下次客户数变化。
func TestShmFirstPacketDuringIdlePublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		reader := activity.NewReader(dir)
		tracker := newSHMRuntimeTracker()
		b, err := json.Marshal(map[string]any{
			"ts": time.Now().Unix(), "level": activity.LevelNoClients,
			"hotspot_active": true, "clients_online": 0,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, activity.FileName), b, 0600); err != nil {
			t.Fatal(err)
		}
		w, err := shm.OpenWriter(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		r, err := shm.OpenReader(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			first := true
			tracker.runPublisher(ctx, reader, func() {
				slots, flows, _ := tracker.snapshot(time.Now().Unix(), reader.Get())
				if first {
					first = false
					tracker.observePacket("02:55:01:02:03:04", "192.0.2.5", "203.0.113.1", false, 443, 80, true, time.Now().Unix())
				}
				if err := w.Write(shm.MonotonicNs(), flows, 0, slots); err != nil {
					t.Error(err)
				}
			}, func() {})
		}()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		frame, err := r.Read()
		if err != nil || frame.Header.DeviceCount != 1 || frame.Devices[0].TxBytes != 80 || frame.Devices[0].Flags&shm.FlagOnline == 0 {
			t.Fatalf("待机交接漏掉首包，设备数=%d，发送字节=%d，错误=%v", frame.Header.DeviceCount, frame.Devices[0].TxBytes, err)
		}
		synctest.Sleep(time.Minute)
		after, err := r.Read()
		if err != nil || after.Header.Seq != frame.Header.Seq+1 {
			t.Fatalf("首包后应只补一次末帧，帧号 %d 到 %d，错误=%v", frame.Header.Seq, after.Header.Seq, err)
		}
	})
}

func useStaticARP(t *testing.T) {
	prev := readARPFn
	t.Cleanup(func() { readARPFn = prev })
	readARPFn = func() ([]byte, error) {
		return []byte("IP address HW type Flags HW address Mask Device\n192.0.2.1 0x1 0x2 02:01:02:03:04:05 * wlan2\n"), nil
	}
}

func TestShmHotspotRestartWithoutCapture(t *testing.T) {
	cfg := fakeLiveAP(t)
	useStaticARP(t)
	d := daemon{cfg: cfg, tracker: newSHMRuntimeTracker()}
	update := func() {
		t.Helper()
		body := fmt.Sprintf(`{"ts":%d,"level":"active","hotspot_active":true,"clients_online":1,"webui_active":true}`, time.Now().Unix())
		if err := atomicWriteString(filepath.Join(cfg.RunDir, activity.FileName), body); err != nil {
			t.Fatal(err)
		}
		actReader.Refresh()
	}
	update()
	ctx, cancel := context.WithCancel(t.Context())
	engine := d.startLeakGuard(ctx)
	defer func() { cancel(); engine.Close() }()
	slots, _, _ := d.tracker.snapshot(time.Now().Unix(), actReader.Get())
	if len(slots) != 1 || slots[0].Flags&shm.FlagOnline == 0 || slots[0].IPv4String() != "192.0.2.1" {
		t.Fatalf("启动时未识别 ARP 设备 %+v", slots)
	}
	putIdleActivity(t, cfg.RunDir, true)
	actReader.Refresh()
	update()
	if slots, _, _ := d.tracker.snapshot(time.Now().Unix(), actReader.Get()); len(slots) != 0 {
		t.Errorf("无采集句柄时重开热点带回了旧设备 %+v", slots)
	}
}

func TestShmHotspotRestartWhileUIActive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := fakeLiveAP(t)
		useStaticARP(t)
		rebindCheckTickEvery = 15 * time.Second
		sw := output.NewWriter(filepath.Join(cfg.RunDir, stateFileName), "test")
		leaks := leakguard.NewEngine(cfg.RunDir)
		defer leaks.Close()
		d := daemon{cfg: cfg, sw: sw, leaks: leaks, tracker: newSHMRuntimeTracker(), ipNames: output.NewIPNameTable(), capture: newWakeSignal()}
		watch := runDirWatch{reader: actReader, onWake: d.wakeAll, onShm: d.tracker.notifyStatus}
		active := func(clients int) {
			t.Helper()
			level := activity.LevelNoClients
			if clients > 0 {
				level = activity.LevelActive
			}
			body := fmt.Sprintf(`{"ts":%d,"level":"%s","hotspot_active":true,"clients_online":%d,"webui_active":true}`, time.Now().Unix(), level, clients)
			if err := atomicWriteString(filepath.Join(cfg.RunDir, activity.FileName), body); err != nil {
				t.Fatal(err)
			}
			watch.activityChanged(watch.snapshot())
		}
		active(0)
		ctx, cancel := context.WithCancel(t.Context())
		defer func() { cancel(); d.workers.Wait() }()
		drain := make(chan struct{})
		rebind := make(chan struct{})
		packets := make(chan string, 1)
		var first *lifecycleHandle
		openCaptureFn = func(opts capture.Options) (captureRunner, error) {
			h := &lifecycleHandle{fakeCaptureHandle: fakeCaptureHandle{iface: opts.Iface, ifindex: 9}}
			if first == nil {
				first = h
			}
			h.runFn = func(attempt context.Context, emit func(capture.Event)) error {
				mac := net.HardwareAddr{2, 1, 2, 3, 4, 5}
				if h != first {
					mac[5]++
				}
				packet := func(addr string) {
					ip := net.ParseIP(addr)
					emit(capture.Event{Kind: capture.EventFlow, Time: time.Now(), ClientMAC: mac,
						ClientIP: ip, SrcIP: ip, RemoteIP: net.ParseIP("203.0.113.1"), DstPort: 443, Bytes: 100})
				}
				if h == first {
					packet("192.0.2.1")
					<-attempt.Done()
					// 已取消的读者仍在处理末包，等到热点重开后才返回。
					select {
					case <-ctx.Done():
					case <-drain:
						packet("192.0.2.2")
					}
					return nil
				}
				select {
				case <-attempt.Done():
					return nil
				case addr := <-packets:
					packet(addr)
				}
				select {
				case <-attempt.Done():
					return nil
				case <-rebind:
					return capture.ErrRebound
				}
			}
			return h, nil
		}
		d.workers.Go(func() { d.runSHM(ctx) })
		d.workers.Go(func() {
			if err := runCapture(ctx, cfg, probe.Result{APIface: cfg.Iface}, sw, nil, d.ipNames, leaks, d.tracker, d.capture, d.wakePeers); err != nil {
				t.Error(err)
			}
		})
		synctest.Wait()
		r, err := shm.OpenReader(cfg.RunDir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		check := func(want string) {
			t.Helper()
			time.Sleep(time.Second)
			synctest.Wait()
			frame, err := r.Read()
			if err != nil {
				t.Fatal(err)
			}
			if want == "" {
				if frame.Header.DeviceCount != 0 {
					t.Errorf("重开后没有新包，却发布了旧地址 %s", frame.Devices[0].IPv4String())
				}
			} else if frame.Header.DeviceCount != 1 || frame.Devices[0].Flags&shm.FlagOnline == 0 || frame.Devices[0].IPv4String() != want {
				t.Errorf("预期仅首包来源 %s，得到 %d 台，首项 %+v", want, frame.Header.DeviceCount, frame.Devices[0])
			}
		}
		check("192.0.2.1")
		unknown := fmt.Sprintf(`{"ts":%d,"known":false,"level":"hotspot_off","hotspot_active":false,"clients_online":0}`, time.Now().Unix())
		if err := atomicWriteString(filepath.Join(cfg.RunDir, activity.FileName), unknown); err != nil {
			t.Fatal(err)
		}
		watch.activityChanged(watch.snapshot())
		check("192.0.2.1")
		putIdleActivity(t, cfg.RunDir, true)
		watch.activityChanged(watch.snapshot())
		time.Sleep(4 * time.Second)
		active(0)
		check("")
		close(drain)
		check("")
		if first.closes != 1 {
			t.Fatalf("关停后，旧采集句柄关闭 %d 次", first.closes)
		}
		packets <- "192.0.2.3"
		check("192.0.2.3")
		active(1)
		rebind <- struct{}{}
		check("")
		packets <- "192.0.2.3"
		check("192.0.2.3")
	})
}

func TestShmConntrackARPAfterRestart(t *testing.T) {
	const aIP = "192.0.2.1"
	for _, tc := range []struct {
		name, bIP           string
		restart             bool
		clients, total, dot int
		bFlows              uint32
	}{
		{"old-address", "192.0.2.2", true, 1, 2, 0, 2},
		{"reused-address", aIP, true, 1, 2, 0, 2},
		{"current-conflict", aIP, false, 1, 2, 0, 1},
		{"partial-capture", "192.0.2.2", true, 2, 3, 1, 2},
		{"blind-replacement", "", true, 1, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fakeLiveAP(t)
			useStaticARP(t)
			path := filepath.Join(cfg.RunDir, "ct")
			old := output.ConntrackPaths
			output.ConntrackPaths = []string{path}
			defer func() { output.ConntrackPaths = old }()
			state := filepath.Join(cfg.RunDir, stateFileName)
			w := output.NewWriter(state, "test")
			tracker := newSHMRuntimeTracker()
			active := func(n int) {
				t.Helper()
				body := fmt.Sprintf(`{"ts":%d,"level":"active","hotspot_active":true,"clients_online":%d,"webui_active":true}`, time.Now().Unix(), n)
				if err := atomicWriteString(filepath.Join(cfg.RunDir, activity.FileName), body); err != nil {
					t.Fatal(err)
				}
				actReader.Refresh()
			}
			scan := func(data string) output.State {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				scanConntrackOrthogonal(cfg, w, nil, tracker)
				if err := w.Flush(); err != nil {
					t.Fatal(err)
				}
				var out output.State
				raw, err := os.ReadFile(state)
				if err != nil || json.Unmarshal(raw, &out) != nil || !out.ConntrackReadable || out.EncDNS == nil {
					t.Fatalf("读取本轮连接数失败 %s %v", raw, err)
				}
				return out
			}
			const prior = "tcp 6 120 ESTABLISHED src=192.0.2.1 dst=198.51.100.11 sport=41111 dport=853\n"
			active(1)
			tracker.bindCapture(actReader.NextHotspotOff())
			if tc.bIP == "" {
				seedSHMTrackerFromARP(tracker, cfg.Iface, time.Now().Unix())
				w.SetMode(string(ModeBlind), "no capture", cfg.Iface, false, false, false)
			}
			if st := scan(prior); st.ConntrackFlows != 1 || st.EncDNS.DoTFlows != 1 {
				t.Fatal("无采集包时须保留 ARP 归属")
			}
			if tc.restart {
				putIdleActivity(t, cfg.RunDir, true)
				actReader.Refresh()
				active(tc.clients)
				if tc.bIP == "" {
					readARPFn = func() ([]byte, error) {
						return []byte("IP address HW type Flags HW address Mask Device\n192.0.2.3 0x1 0x2 02:01:02:03:04:07 * wlan2\n"), nil
					}
					st := scan(prior + "tcp 6 60 ESTABLISHED src=192.0.2.3 dst=203.0.113.10 sport=42001 dport=443\n")
					if st.ConntrackFlows != tc.total || st.EncDNS.DoTFlows != tc.dot {
						t.Fatalf("无抓包重开后只应计入新 ARP，连接表=%d DoT=%d", st.ConntrackFlows, st.EncDNS.DoTFlows)
					}
					return
				}
				cfg.lease.resetHotspotSession(w, tracker)
				tracker.bindCapture(actReader.NextHotspotOff())
			}
			tracker.observePacket("02:01:02:03:04:06", tc.bIP, "203.0.113.10", false, 443, 222, true, time.Now().Unix())
			data := fmt.Sprintf("tcp 6 60 ESTABLISHED src=%s dst=203.0.113.10 sport=42001 dport=443\ntcp 6 60 ESTABLISHED src=%s dst=203.0.113.11 sport=42002 dport=443\n", tc.bIP, tc.bIP)
			if tc.bIP != aIP {
				data += prior
			}
			for range 2 {
				st := scan(data)
				slots, hot, host := tracker.snapshot(time.Now().Unix(), actReader.Get())
				if st.ConntrackFlows != tc.total || st.EncDNS.DoTFlows != tc.dot || int(hot) != tc.total || host != 0 || len(slots) != 1 || slots[0].ActiveFlows != tc.bFlows {
					t.Fatalf("连接表=%d DoT=%d 热点=%d 本机=%d 设备=%+v", st.ConntrackFlows, st.EncDNS.DoTFlows, hot, host, slots)
				}
			}
			if tc.restart && tc.bIP != aIP && tc.clients == 1 {
				cfg.lease.resetHotspotSession(w, tracker)
				tracker.bindCapture(actReader.NextHotspotOff())
				st := scan(prior)
				if st.ConntrackFlows != 0 || st.EncDNS.DoTFlows != 0 || st.EncDNS.DoTAttempts != 1 {
					t.Fatalf("重绑后首包前带回旧连接，连接表=%d DoT=%+v", st.ConntrackFlows, st.EncDNS)
				}
			}
		})
	}
}
