package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestPowerDumpsysUnavailableAndBounded(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("private Linux command fixture")
	}
	for _, dir := range []string{"/system/bin", "/system/xbin", "/vendor/bin"} {
		if _, err := os.Stat(filepath.Join(dir, "dumpsys")); !os.IsNotExist(err) {
			t.Skip("device command present")
		}
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	scan := func() (string, error) {
		return dumpsysScanArgs([]string{"power"}, []string{"mWakefulness="}, 250*time.Millisecond)
	}
	if out, err := scan(); err == nil || out != "" {
		t.Fatal("missing command returned data")
	}
	for _, hit := range []bool{false, true} {
		script := "#!/bin/sh\n"
		if hit {
			script += "echo mWakefulness=Dozing\n"
		}
		if err := os.WriteFile(filepath.Join(dir, "dumpsys"), []byte(script+"exec /bin/sleep 10\n"), 0700); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		out, err := scan()
		if time.Since(start) > 3*time.Second || hit != (err == nil) || hit != (out == "mWakefulness=Dozing\n") {
			t.Fatalf("hit=%t elapsed=%s out=%q err=%v", hit, time.Since(start), out, err)
		}
	}
}
