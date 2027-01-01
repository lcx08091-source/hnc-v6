package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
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
