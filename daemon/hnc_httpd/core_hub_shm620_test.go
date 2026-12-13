package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/shm"
)

func TestCoreHubSHM620RevalidateOpenReader(t *testing.T) {
	if runInFreshHubProcess(t) {
		return
	}
	for _, kind := range []string{"symbolic", "hard"} {
		t.Run(kind, func(t *testing.T) {
			srv, _ := setupTestV6Server(t)
			hub := srv.CoreHub()
			defer hub.Close()
			run := filepath.Join(srv.hncDir, "run")
			path := shm.FilePath(run)
			peer := path + ".alias"
			read := func() (dpiShmReadResult, error) {
				t.Helper()
				got, _, err := hub.readAndDecodeShmLocked(run, path, time.Now(), false)
				return got, err
			}
			seed := func(count uint32) {
				t.Helper()
				w, err := shm.OpenWriter(run)
				if err != nil {
					t.Fatal(err)
				}
				if err := w.Write(shm.MonotonicNs(), count, 0, nil); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				got, err := read()
				if err != nil || !got.Valid || got.HotspotFlows != count {
					t.Fatalf("initial read valid=%t count=%d err=%v", got.Valid, got.HotspotFlows, err)
				}
			}
			seed(7)
			if kind == "symbolic" {
				if err := os.Rename(path, peer); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(peer, path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Link(path, peer); err != nil {
				t.Fatal(err)
			}
			got, err := read()
			if got.Valid || got.Source != "json_fallback" || got.FallbackReason == "" || err == nil {
				t.Errorf("cached alias read as normal valid=%t source=%q reason=%q err=%v", got.Valid, got.Source, got.FallbackReason, err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			seed(14)
		})
	}
}
