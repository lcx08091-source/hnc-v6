package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestQueueExtraWaitBoundaries(t *testing.T) {
	for _, scenario := range []string{"bound", "one owner only", "short command", "no deadline", "cancel", "replaced inode", "changed owner", "unknown", "missing", "invalid", "not alive", "pre-canceled"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				lock := filepath.Join(dir, "run", "tc_action.lock")
				if err := os.MkdirAll(lock, 0755); err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(lock, "owner")
				start := time.Now()
				valid := fmt.Sprintf("%d v6_sync %d\n", os.Getpid(), start.Unix())
				d := &delayChange{dir: dir, commandDeadline: start.Add(96 * time.Second)}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				want := valid
				var elapsed time.Duration
				var stopped bool
				switch scenario {
				case "bound", "one owner only":
					elapsed = 6 * time.Second
				case "short command":
					d.commandDeadline = start.Add(54 * time.Second)
				case "no deadline":
					d.commandDeadline = time.Time{}
				case "cancel":
					stopped = true
					elapsed = time.Second
					time.AfterFunc(time.Second, cancel)
				case "pre-canceled":
					stopped = true
					cancel()
				case "replaced inode", "changed owner":
					elapsed = 300 * time.Millisecond
					time.AfterFunc(250*time.Millisecond, func() {
						if scenario == "replaced inode" {
							if err := os.Rename(lock, lock+".old"); err != nil {
								t.Error(err)
								return
							}
							if err := os.Mkdir(lock, 0755); err != nil {
								t.Error(err)
								return
							}
						} else {
							want = fmt.Sprintf("%d set_sqm %d\n", os.Getpid(), start.Unix())
						}
						if err := os.WriteFile(file, []byte(want), 0600); err != nil {
							t.Error(err)
						}
					})
				case "unknown":
					want = fmt.Sprintf("%d restore %d\n", os.Getpid(), start.Unix())
				case "invalid":
					want = fmt.Sprintf("%d v6_sync garbage\n", os.Getpid())
				case "not alive":
					want = "0 v6_sync 100\n"
				}
				if scenario != "missing" {
					writeFileT(t, file, want)
				}
				err := d.awaitQueueSync(ctx, delayCommandSeconds)
				if scenario == "one owner only" {
					if e := d.awaitQueueSync(ctx, delayCommandSeconds); e != nil {
						t.Fatal(e)
					}
				}
				if stopped && !errors.Is(err, context.Canceled) || !stopped && err != nil || time.Since(start) != elapsed {
					t.Fatalf("unexpected wait %v, error %v, expected %v cancel %v", time.Since(start), err, elapsed, stopped)
				}
				synctest.Wait()
				got, e := os.ReadFile(file)
				if scenario == "missing" {
					if !os.IsNotExist(e) {
						t.Errorf("created owner: %q %v", got, e)
					}
				} else if e != nil || string(got) != want {
					t.Errorf("live record changed: %q %v", got, e)
				}
			})
		})
	}
}
