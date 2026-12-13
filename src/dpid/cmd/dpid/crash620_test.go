package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCrashLoopRecentAndBounded620(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, crashFlagFile)
	now := time.Now().Unix()
	recent := fmt.Sprintf("%d\n", now)
	old := fmt.Sprintf("%d\n", now-130)
	future := fmt.Sprintf("%d\n", now+3600)
	for _, tc := range []struct {
		line string
		want bool
	}{
		{old, false}, {future, false}, {fmt.Sprintf(" \t%d \r\n", now), true},
		{fmt.Sprintf("%d\n", now+3), true}, {recent, true},
	} {
		body := strings.Repeat(tc.line, maxCrashesAllowed)
		recoveryWrite620(t, path, body)
		if got := checkCrashLoop(dir) != ""; got != tc.want {
			t.Errorf("loop=%t for %q", got, tc.line)
		}
		recoveryExpect620(t, path, body)
	}
	mixed := strings.Repeat(old, 1000) + "broken\n" + strings.Repeat(recent, maxCrashesAllowed)
	recoveryWrite620(t, path, mixed)
	if checkCrashLoop(dir) == "" {
		t.Fatal("recent records lost behind old/invalid records")
	}
	recoveryWrite620(t, path, strings.Repeat(old, 1000)+recent)
	armCrashFlag(dir)
	if st, err := os.Stat(path); err != nil || st.Size() > 4096 {
		t.Errorf("unbounded crash record: %v %v", st, err)
	}
	clearCrashFlag(dir)
	recoveryExpect620(t, path, recent)
}

func TestCrashArmOwnsOnlyCurrentRecord620(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, crashFlagFile)
	now := time.Now().Unix()
	other := fmt.Sprintf("%d\n", now-3)
	recoveryWrite620(t, path, other)
	clearCrashFlag(dir)
	recoveryExpect620(t, path, other)
	recoveryWrite620(t, path, other)
	armCrashFlag(dir)
	armCrashFlag(dir)
	if checkCrashLoop(dir) != "" {
		t.Error("repeated arm by same process created crash loop")
	}
	clearCrashFlag(dir)
	recoveryExpect620(t, path, other)
	armCrashFlag(dir)
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	replaced := fmt.Sprintf("%d\n%d\n", now-2, now)
	recoveryWrite620(t, path, replaced)
	clearCrashFlag(dir)
	recoveryExpect620(t, path, replaced)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	armCrashFlag(dir)
	if checkCrashLoop(dir) != "" {
		t.Fatal("single protection arm interpreted as a loop")
	}
	clearCrashFlag(dir)
	recoveryAbsent620(t, path)
}

func TestCrashAndCountRejectAliases620(t *testing.T) {
	for _, name := range []string{crashFlagFile, "dpid.start_count"} {
		for _, kind := range []string{"symlink", "hardlink"} {
			t.Run(name+"_"+kind, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, name)
				external := filepath.Join(t.TempDir(), "other")
				recoveryWrite620(t, external, "3\n")
				link := os.Symlink
				if kind == "hardlink" {
					link = os.Link
				}
				if err := link(external, path); err != nil {
					t.Fatal(err)
				}
				prior, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if name == crashFlagFile {
					armCrashFlag(dir)
					clearCrashFlag(dir)
				} else {
					bumpStartCount(dir)
				}
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(prior, after) {
					t.Errorf("replaced external marker %v", err)
				}
				recoveryExpect620(t, external, "3\n")
			})
		}
	}
}

func TestStartCountInvalidAndOverflow620(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dpid.start_count")
	bumpStartCount(dir)
	recoveryExpect620(t, path, "1")
	recoveryWrite620(t, path, " 41\n")
	bumpStartCount(dir)
	recoveryExpect620(t, path, "42")
	for _, s := range []string{"-1", "unknown", "9223372036854775807", strings.Repeat(" ", 512) + "0"} {
		recoveryWrite620(t, path, s)
		bumpStartCount(dir)
		if got, err := os.ReadFile(path); err != nil || string(got) != s {
			t.Errorf("invalid %d-byte counter became %q: %v", len(s), got, err)
		}
	}
}
func TestStartMarkersNeverBlock620(t *testing.T) {
	for _, name := range []string{crashFlagFile, "dpid.start_count"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			if err := syscall.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				if name == crashFlagFile {
					_ = checkCrashLoop(dir)
				} else {
					bumpStartCount(dir)
				}
			}()
			select {
			case <-done:
			case <-time.After(500 * time.Millisecond):
				if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					_ = f.Close()
					<-done
				}
				t.Fatal("counter read blocked")
			}
			if name == crashFlagFile {
				done = make(chan struct{})
				go func() { defer close(done); armCrashFlag(dir); clearCrashFlag(dir) }()
				select {
				case <-done:
				case <-time.After(500 * time.Millisecond):
					if f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
						<-done
						_ = f.Close()
					}
					t.Fatal("counter write blocked")
				}
			}
			if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
				t.Fatal("marker replaced unsafe object")
			}
		})
	}
}
