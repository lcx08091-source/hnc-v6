package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func controlScript620(t *testing.T, body string) string {
	t.Helper()
	d := t.TempDir()
	for _, sub := range []string{"bin", "run", "data", "logs"} {
		if err := os.Mkdir(filepath.Join(d, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d, "bin", "probe.sh"), []byte("#!"+testShellBin()+"\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRunBinContext620(t *testing.T) {
	dir := controlScript620(t, `echo exec > "$HNC_DIR/run/started"
sleep 30
echo leaked > "$HNC_DIR/run/late"`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rc, _ := runBinContext(ctx, dir, "probe.sh"); rc != 125 {
		t.Fatalf("canceled rc=%d", rc)
	}
	if _, err := os.Stat(dir + "/run/started"); !os.IsNotExist(err) {
		t.Fatal("spawned despite pre-cancel")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	if rc, _ := runBinContext(ctx, dir, "probe.sh"); rc != 124 || time.Since(start) > 3*time.Second {
		t.Fatalf("deadline rc=%d waited=%v", rc, time.Since(start))
	}
	if _, err := os.Stat(dir + "/run/started"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/run/late"); !os.IsNotExist(err) {
		t.Fatal("timed-out script continued")
	}
}
