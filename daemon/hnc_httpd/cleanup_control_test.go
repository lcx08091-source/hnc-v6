package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestCleanupSuppressionWindow(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "run", "cleanup_rules.marker")
	now := time.Unix(1_800_000_000, 0)
	if cleanupRulesSuppressedAt(dir, now) {
		t.Fatal("marker missing")
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0700); err != nil {
		t.Fatal(err)
	}
	for age, active := range map[int64]bool{-6: false, -5: true, 0: true, 599: true, 600: false} {
		writeFileT(t, marker, strconv.FormatInt(now.Unix()-age, 10)+"\n")
		if cleanupRulesSuppressedAt(dir, now) != active {
			t.Fatalf("age %d want active=%v", age, active)
		}
	}
	for _, invalid := range []string{"", "0", "1x", "9223372036854775807", "-9223372036854775808"} {
		writeFileT(t, marker, invalid)
		if cleanupRulesSuppressedAt(dir, now) {
			t.Fatal(invalid)
		}
	}
	if err := os.Rename(marker, marker+".old"); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, marker+".old", strconv.FormatInt(now.Unix(), 10))
	if err := os.Symlink(marker+".old", marker); err != nil {
		t.Fatal(err)
	}
	if cleanupRulesSuppressedAt(dir, now) {
		t.Fatal("followed marker symlink")
	}
}
