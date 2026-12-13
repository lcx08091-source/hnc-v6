package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"hnc.io/dpid/activity"
)

func TestDetectorMustExplicitlyReportOff620(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for _, tc := range []struct {
		fields string
		off    bool
	}{
		{`"schema":1,"iface":""`, true},
		{`"schema":1,"iface":"","method":"none"`, true},
		{`"schema":1`, false},
		{`"schema":1,"iface":null`, false},
		{`"schema":1,"iface":"ap8","iface":""`, false},
		{`"schema":1,"iface":"","method":"scan"`, false},
		{`"schema":1,"iface":"","ipv4":"10.2.0.1"`, false},
		{`"iface":""`, false},
	} {
		recoveryWrite620(t, filepath.Join(dir, "iface_detect.json"), fmt.Sprintf(`{"ts":%d,%s}`, now.Unix(), tc.fields))
		if got := isFreshEmptyIfaceDetect(dir, now); got != tc.off {
			t.Errorf("%s: got off=%t", tc.fields, got)
		}
	}
}
func TestStandbyRereadNonblocking620(t *testing.T) {
	for _, name := range []string{"iface_detect.json", activity.FileName} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, name)
			old := actReader
			defer func() { actReader = old }()
			reader := activity.NewReader(dir)
			actReader = reader
			if name == activity.FileName {
				recoveryWrite620(t, p, fmt.Sprintf(`{"ts":%d,"level":"hotspot_off","hotspot_active":false,"clients_online":0}`, time.Now().Unix()))
				if !reader.Get().HotspotOff() {
					t.Fatal("expected cached off")
				}
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
			if err := syscall.Mkfifo(p, 0600); err != nil {
				t.Fatal(err)
			}
			done := make(chan bool, 1)
			go func() {
				if name == activity.FileName {
					done <- isHotspotActiveOrUnknown(dir)
				} else {
					done <- !isFreshEmptyIfaceDetect(dir, time.Now())
				}
			}()
			select {
			case unknown := <-done:
				if !unknown {
					t.Error("invalid state turned off capture")
				}
			case <-time.After(500 * time.Millisecond):
				if f, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					_ = f.Close()
					<-done
				}
				t.Fatal("standby check blocked on FIFO")
			}
		})
	}
}
