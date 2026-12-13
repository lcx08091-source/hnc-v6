//go:build linux

package main

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

// 两个本地 datagram socket 模拟内核订阅。验证换代不依赖下一条事件把 Read 唤醒。
func TestCTFeedSubscription620(t *testing.T) {
	for _, isNew := range []bool{false, true} {
		name := "destroy"
		if isNew {
			name = "new"
		}
		t.Run(name, func(t *testing.T) {
			s, _, _ := newV6TestMux(t)
			oldActivity := activityNow()
			activityPublish(Activity{Known: true, HotspotActive: true, HotspotIface: "wlan2", ClientsOnline: 1, ScreenKnown: true, ScreenOn: true})
			defer activityPublish(oldActivity)
			open, loop := &ctOpenDestroySubFn, s.CtEventLoop
			if isNew {
				open, loop = &ctOpenNewSubFn, s.CtNewEventLoop
			}
			oldOpen := *open
			defer func() { *open = oldOpen }()
			var mu sync.Mutex
			var peers []int
			notify := make(chan string, 16)
			stop, done := make(chan struct{}), make(chan struct{})
			*open = func() (*netlinkSubConn, error) {
				pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
				if err != nil {
					return nil, err
				}
				mu.Lock()
				peers = append(peers, pair[1])
				mu.Unlock()
				c := newNetlinkSubConnFromFile(os.NewFile(uintptr(pair[0]), "ct-feed-620"))
				c.onClose = func() { notify <- "close" }
				notify <- "open"
				return c, nil
			}
			go func() { defer close(done); loop(stop) }()
			defer func() {
				close(stop)
				<-done
				mu.Lock()
				defer mu.Unlock()
				for _, fd := range peers {
					_ = syscall.Close(fd)
				}
			}()
			check := func(want string) {
				t.Helper()
				select {
				case got := <-notify:
					if got != want {
						t.Fatalf("got %q, want %q", got, want)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("等待 %s 超时，上一订阅可能仍在读取", want)
				}
			}
			check("open")
			for i := 0; i < 3; i++ {
				rotateCTFeed()
				check("close")
				check("open")
			}
			activityPublish(Activity{Known: true, HotspotActive: false})
			check("close")
			rotateCTFeed()
			select {
			case got := <-notify:
				t.Fatalf("热点关停期间仍有动作 %s", got)
			case <-time.After(40 * time.Millisecond):
			}
		})
	}
}

func TestUsageDeviceViewsRotate620(t *testing.T) {
	for _, kind := range []string{"reset", "replace", "stopped"} {
		t.Run(kind, func(t *testing.T) {
			dir, s, now, set := usageSessionFixture(t)
			writeFileT(t, filepath.Join(dir, "data/rules.json"), `{"devices":{},"blacklist":[]}`)
			flow := newSimFlow("udp", usageTarget, 1002, 20001)
			flow.e.Src = usageIP
			fsSt = newFSState()
			defer flowShapeReset()
			for i := 0; i < 9; i++ {
				fsSt.observe(now.Add(time.Duration(i)*10*time.Second), []ctEntry{flow.add(70000, 70000, 500, 500)}, nil, map[string]string{usageIP: period620Dev}, nil)
			}
			fsSt.publish()
			read := func() string {
				t.Helper()
				code, p := s.buildDevicesPayload()
				items, ok := p["devices"].([]map[string]any)
				if code != 200 || !ok || len(items) != 1 {
					t.Fatalf("devices %d %+v", code, items)
				}
				return items[0]["traffic_type"].(trafficType).Type
			}
			if got := read(); got != ttVoice {
				t.Fatalf("应先观察到通话，实际 %q", got)
			}
			switch kind {
			case "reset":
				set(usageSessionB, "")
			case "replace":
				set(usageSessionB, "kuaishou")
			case "stopped":
				if err := os.WriteFile(filepath.Join(dir, "run/dpid.lock"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctState.mu.Lock()
			ctState.snap = &ctSnapshot{at: time.Now(), readable: true, partial: true, acct: true}
			ctState.mu.Unlock()
			s.appUsageTick(now.Add(10 * time.Second))
			if got := read(); got != ttUnknown {
				t.Errorf("采集换代且连接表不完整时仍展示旧信号 %q", got)
			}
		})
	}
}
