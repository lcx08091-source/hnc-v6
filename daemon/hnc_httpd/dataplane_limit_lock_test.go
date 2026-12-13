//go:build linux || android

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLimitLockDoesNotReapLiveOwner(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "run", "tc_action.lock")
	if err := os.MkdirAll(lock, 0700); err != nil {
		t.Fatal(err)
	}
	holder := fmt.Sprintf("%d script_restore %d\n", os.Getpid(), time.Now().Unix()-180)
	if err := os.WriteFile(filepath.Join(lock, "owner"), []byte(holder), 0600); err != nil {
		t.Fatal(err)
	}
	release, err := acquireNativeDataplaneLock(dir, "new_limit")
	if err == nil {
		release()
		t.Fatal("live owner stolen solely due to age")
	}
	content, err := os.ReadFile(filepath.Join(lock, "owner"))
	if err != nil || string(content) != holder {
		t.Fatalf("unexpected holder %q %v", content, err)
	}
}

func TestLimitLockReleaseMustMatchGeneration(t *testing.T) {
	for _, samePID := range []bool{false, true} {
		t.Run(fmt.Sprint(samePID), func(t *testing.T) {
			dir := t.TempDir()
			lock := filepath.Join(dir, "run", "tc_action.lock")
			release, err := acquireNativeDataplaneLock(dir, "first")
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if err := os.Rename(lock, lock+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(lock, 0700); err != nil {
				t.Fatal(err)
			}
			if samePID {
				old, err := os.ReadFile(filepath.Join(lock+".old", "owner"))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(lock, "owner"), old, 0600); err != nil {
					t.Fatal(err)
				}
			}
			release()
			if _, err := os.Stat(lock); err != nil {
				t.Fatal("new owner's lock was unlinked", err)
			}
		})
	}
}

func TestLimitLockConcurrentReclaimAndContention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "tc_action.lock")
	if err := os.MkdirAll(filepath.Join(path, "reclaim"), 0700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Minute)
	old := fmt.Sprintf("99999999 restore %d\n", past.Unix())
	if err := os.WriteFile(filepath.Join(path, "owner"), []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	claim := filepath.Join(path, "reclaim", "owner")
	if err := os.WriteFile(claim, []byte(fmt.Sprint(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Dir(claim), past, past); err != nil {
		t.Fatal(err)
	}
	if tryReclaimTCActionLock(path) {
		t.Fatal("stole active reclaim guard")
	}
	if owner, err := os.ReadFile(claim); err != nil || string(owner) != fmt.Sprint(os.Getpid()) {
		t.Fatal("active claimant lost")
	}
	if err := os.WriteFile(claim, []byte("99999999"), 0600); err != nil {
		t.Fatal(err)
	}
	const workers = 10
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			done, err := acquireNativeDataplaneLock(dir, "contend")
			if err != nil {
				results <- err
				return
			}
			f, err := os.OpenFile(filepath.Join(dir, "in_section"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err == nil {
				_ = f.Close()
				time.Sleep(time.Millisecond)
				err = os.Remove(filepath.Join(dir, "in_section"))
			}
			done()
			results <- err
		}()
	}
	for i := 0; i < workers; i++ {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
}

func TestLimitLockRejectsForeignFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "tc_action.lock")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "must-survive")
	if err := os.WriteFile(outside, []byte("99999999 stale 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(path, "owner")); err != nil {
		t.Fatal(err)
	}
	if tryReclaimTCActionLock(path) {
		t.Fatal("unsafe symlink reclamation")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal(err)
	}
}

func TestLimitLockMultipleReapers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tc_action.lock")
	for iteration := 0; iteration < 16; iteration++ {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "owner"), []byte("99999999 restore 1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		const workers = 16
		start := make(chan struct{})
		results := make(chan bool, workers)
		for i := 0; i < workers; i++ {
			go func() {
				<-start
				results <- tryReclaimTCActionLock(path)
			}()
		}
		close(start)
		hits := 0
		for i := 0; i < workers; i++ {
			if <-results {
				hits++
			}
		}
		items, err := os.ReadDir(dir)
		if hits != 1 || err != nil || len(items) != 0 {
			t.Fatalf("iteration=%d reclaimed=%d files=%v err=%v", iteration, hits, items, err)
		}
	}
}

// 可重复构造“隔离时已 pin 旧代，获胜者移走锁目录后，迟到者在旧 fd 上 mkdir”的时序。
func TestLimitLockLateClaimAfterIsolation(t *testing.T) {
	for _, foreign := range []bool{true, false} {
		t.Run(fmt.Sprint(foreign), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "tc_action.lock")
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			l, err := pinDPLock(path)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			stale := path + ".stale.1.2"
			if err := os.Rename(path, stale); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "owner"), []byte("new"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := l.Mkdir("reclaim", 0700); err != nil {
				t.Fatal(err)
			}
			if foreign {
				if err := os.WriteFile(filepath.Join(stale, "reclaim", "extra"), []byte("proof"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if ok := finishReclaimedTC(l, stale); ok == foreign {
				t.Fatalf("cleanup=%v", ok)
			}
			if foreign {
				if b, err := os.ReadFile(filepath.Join(stale, "reclaim", "extra")); err != nil || string(b) != "proof" {
					t.Fatalf("unknown data removed: %q %v", b, err)
				}
			} else if _, err := os.Stat(stale); !os.IsNotExist(err) {
				t.Fatalf("stale generation leaked: %v", err)
			}
			if b, err := os.ReadFile(filepath.Join(path, "owner")); err != nil || string(b) != "new" {
				t.Fatalf("new owner was damaged: %q %v", b, err)
			}
		})
	}
}
