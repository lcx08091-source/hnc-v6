package activity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestActivityIncompleteIsUnknown620(t *testing.T) {
	now := time.Now()
	off := `"level":"hotspot_off","hotspot_active":false,"clients_online":0`
	active := `"level":"active","hotspot_active":true,"clients_online":1`
	body := func(s string, offset int64) []byte { return []byte(fmt.Sprintf(`{"ts":%d,%s}`, now.Unix()+offset, s)) }
	for _, s := range []string{
		`"level":"hotspot_off"`,
		`"level":"active","clients_online":1`,
		`"level":"active","hotspot_active":true`,
		`"level":"hotspot_off","hotspot_active":null,"clients_online":0`,
		`"level":"hotspot_off","hotspot_active":true,"clients_online":0`,
		`"level":"active","hotspot_active":false,"clients_online":1`,
		`"level":"no_clients","hotspot_active":true,"clients_online":5`,
		`"level":"active","hotspot_active":true,"clients_online":-1`,
		off + `,"known":false`, off + `,"known":null`,
	} {
		if got := Parse(body(s, 0), now); got.OK || !got.Hotspot || got.ShmShouldSleep() || got.Level != LevelUnknown {
			t.Errorf("unexpected standby for %s: %+v", s, got)
		}
	}
	for _, s := range []string{off, off + `,"known":true`} {
		if got := Parse(body(s, 0), now); !got.HotspotOff() {
			t.Errorf("legacy/current explicit off ignored: %+v", got)
		}
	}
	if s := Parse(body(off, 1), now); s.OK {
		t.Error("future inactivity accepted")
	}
	if s := Parse(body(active+`,"screen_known":true`, 0), now); s.Quiet {
		t.Error("missing screen_on treated as screen off")
	}
}

func TestActivityReaderRejectsUnsafeAndOversized620(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "oversized", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, FileName)
			other := filepath.Join(dir, "external")
			off := line(time.Now().Unix(), LevelHotspotOff, false, true, false, 0, false)
			if err := os.WriteFile(other, off, 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(other, path)
			case "hardlink":
				err = os.Link(other, path)
			case "oversized":
				err = os.WriteFile(path, append(off, strings.Repeat(" ", 128<<10)...), 0600)
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			reader := NewReader(dir)
			done := make(chan Snapshot, 1)
			go func() { done <- reader.Get() }()
			select {
			case got := <-done:
				if got.OK || got.HotspotOff() {
					t.Errorf("accepted unsafe snapshot: %+v", got)
				}
			case <-time.After(500 * time.Millisecond):
				if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					_ = f.Close()
				}
				t.Fatal("reader blocked on runtime file")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, off, 0600); err != nil {
				t.Fatal(err)
			}
			reader.Invalidate()
			if !reader.Get().HotspotOff() {
				t.Fatal("fresh state not recovered after repair")
			}
		})
	}
}
