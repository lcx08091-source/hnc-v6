//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLeashConfigRejectsFIFO(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	e := s.v6State().leash
	path := filepath.Join(dir, "data", "update_leash.json")
	for _, f := range []string{path, filepath.Join(dir, "etc", "dpi_rules.d", "96-system-updates-v6.json")} {
		if err := syscall.Mkfifo(f, 0600); err != nil {
			t.Fatal(err)
		}
	}
	unblock := make(chan struct{})
	go func() { e.ReloadFromDisk(); close(unblock) }()
	select {
	case <-unblock:
	case <-time.After(time.Second):
		t.Fatal("FIFO blocked startup")
	}
	resp := doV6JSONReq(t, mux, "POST", testLeashPath, testLeashRepair)
	if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeNamedPipe == 0 || resp.Code != 503 || e.summary()["enabled"] != false {
		t.Fatalf("unsafe config changed: %v %v code=%d", st, err, resp.Code)
	}
}
