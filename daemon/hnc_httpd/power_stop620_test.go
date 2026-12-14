package main

import (
	"os"
	"testing"
	"time"
)

func TestPowerWait620ShutdownOverridesOverdue(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	if powerWait(stop, "mac_merge", time.Now().Add(-24*time.Hour), nil) {
		t.Fatal("shutdown requested, scheduled an overdue reconciliation anyway")
	}
}

func TestRMAC620DrainingDoesNotStartMergeTick(t *testing.T) {
	dir, s, _ := mmFixture(t)
	now := time.Now()
	s.beginShutdown()
	s.macMergeTick(now)
	if _, err := os.Stat(macMergePath(dir)); !os.IsNotExist(err) {
		t.Fatalf("merge tick published a new profile while draining: %v", err)
	}
	dir2, serving, _ := mmFixture(t)
	serving.macMergeTick(now)
	if _, err := os.Stat(macMergePath(dir2)); err != nil {
		t.Fatalf("normal merge tick did not publish: %v", err)
	}
}
