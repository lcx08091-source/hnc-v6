package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRadioMaintenanceTakeover(t *testing.T) {
	p := testPhone(t)
	original := p.masks
	s := p.server()
	trialOp(t, s, "disable_nr", selectedTicket(t, s, 2), "trial")
	after := p.masks
	resume := func() error {
		c := newRadioTrialController(s.hncDir)
		c.bridge = p.run
		return recoverCardOffline(c)
	}
	// The original daemon is gone. The replacement must load the journal
	// from disk, recheck the same card and ignore changed data roles.
	p.role = "1 1"
	p.guard = "CALL"
	if resume() == nil || len(p.writes) != 1 || p.masks != after {
		t.Fatal("recovery during a call")
	}
	id := p.ids[1]
	p.ids[1] = strings.Repeat("f", 64)
	p.guard = "OK"
	if resume() == nil || len(p.writes) != 1 || p.masks != after {
		t.Fatal("wrote to a different subscription or lost the record")
	}
	p.ids[1] = id
	if err := resume(); err != nil || len(p.writes) != 2 || !strings.HasPrefix(p.writes[1], "RESTORE 2 ") || p.masks != original {
		t.Fatal("same-card offline recovery did not complete", err)
	}
	if _, err := os.Lstat(s.radioTrial.path()); !os.IsNotExist(err) {
		t.Fatal("recovery record not retired")
	}
	p.intercept = func(string) string { t.Fatal("unexpected phone work after recovery"); return "" }
	if err := resume(); err != nil {
		t.Fatal(err)
	}
}

func TestRadioMaintenanceNoFalseSuccess(t *testing.T) {
	p := testPhone(t)
	s := p.server()
	trialOp(t, s, "disable_nr", selectedTicket(t, s, 1), "trial")
	restores := 0
	p.intercept = func(line string) string {
		if strings.HasPrefix(line, "RESTORE ") {
			restores++
			return "ACK" // no actual change
		}
		return ""
	}
	for i := 0; i < cardAutoRestores+1; i++ {
		c := newRadioTrialController(s.hncDir)
		c.bridge = p.run
		if err := recoverCardOffline(c); err == nil || c.trial == nil || !c.ownsRecord() {
			t.Fatal("lost an unresolved record after an unverified receipt")
		}
	}
	if restores != cardAutoRestores {
		t.Fatalf("persisted attempts not respected: %d", restores)
	}
}

// Use the actual CLI under its own instance lock. No radio command can
// run in these cases. Broken rules must not block the maintenance entry.
func TestRadioMaintenanceEntry(t *testing.T) {
	if dir := os.Getenv("HNC_TEST_RADIO_OFFLINE_ROOT"); dir != "" {
		os.Args = []string{"hnc_httpd", "-hnc-dir", dir, "-recover-radio"}
		if extra := os.Getenv("HNC_TEST_RADIO_OFFLINE_ARG"); extra != "" {
			os.Args = append(os.Args, extra)
		}
		main()
		return
	}
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), "{")
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	const secret = "fake-private-data"
	invoke := func(want int, extra string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRadioMaintenanceEntry$")
		cmd.Env = append(os.Environ(), "HNC_TEST_RADIO_OFFLINE_ROOT="+dir, "HNC_TEST_RADIO_OFFLINE_ARG="+extra)
		b, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if want == 0 && err != nil || want != 0 && (!errors.As(err, &ee) || ee.ExitCode() != want) ||
			strings.Contains(string(b), "HNC_RADIO=verified") != (want == 0) || strings.Contains(string(b), secret) {
			t.Fatalf("offline status %v, want %d, or unsafe receipt", err, want)
		}
	}
	lock, err := os.OpenFile(filepath.Join(run, "httpd.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"-cleanup-tun0", "-rescue-run", "-recover-backup", "-rollback-config=restore", "-version", "unexpected"} {
		invoke(65, extra)
	}
	invoke(75, "")
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	invoke(0, "")
	path := filepath.Join(dir, "data", "radio_trial.pending")
	if err := os.WriteFile(path, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(74, "")
	if b, err := os.ReadFile(path); err != nil || string(b) != secret {
		t.Fatal("discarded unverified recovery record")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), path); err != nil {
		t.Fatal(err)
	}
	invoke(74, "")
	if _, err := os.Readlink(path); err != nil {
		t.Fatal("removed a foreign path")
	}
}

func TestRadioMaintenanceGraceOnlyWhilePending(t *testing.T) {
	p := testPhone(t)
	s := p.server()
	c := s.radioTrial
	if c.recoveryGrace() != 0 {
		t.Fatal("unrelated shutdown delayed")
	}
	v := trialOp(t, s, "disable_nr", selectedTicket(t, s, 2), "trial")
	c.mu.Lock()
	grace := c.recoveryGrace()
	c.mu.Unlock()
	if grace < modemRecoveryBudget {
		t.Fatal("grace shorter than restore timeout")
	}
	trialOp(t, s, "restore", v.Token, "restored")
	if c.recoveryGrace() != 0 {
		t.Fatal("stale extension")
	}
}

func TestRadioMaintenanceDuringPendingConfigImport(t *testing.T) {
	if allowedRestoreTarget("radio_trial.pending") {
		t.Fatal("private journal included in configuration import")
	}
	for _, backend := range []string{"user", "qmi", "android"} {
		t.Run(backend, func(t *testing.T) {
			var s *server
			var install func(*server)
			var writes func() int
			if backend == "user" {
				p := testPhone(t)
				s = p.server()
				trialOp(t, s, "disable_nr", selectedTicket(t, s, 2), "trial")
				install = func(s *server) { s.radioTrial.bridge = p.run }
				writes = func() int { return len(p.writes) }
			} else {
				r, tmp, _ := trialLockRig(t, backend)
				s = tmp
				install = r.install
				writes = func() int { return len(r.writes) }
			}
			data := filepath.Join(s.hncDir, "data")
			if _, err := stageBackupTransaction(data, map[string][]byte{"rules.json": []byte("{}")}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(data, backupTxnDir, backupTxnMarker)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			c := newRadioTrialController(s.hncDir)
			s.radioTrial = c
			install(s)
			if err := recoverCardOffline(c); err != nil || c.trial != nil || writes() != 2 {
				t.Fatal("import blocked emergency restore", err, writes())
			}
			after, err := os.ReadFile(path)
			if err != nil || string(before) != string(after) || checkConfigWriteTarget(s.hncDir) == nil {
				t.Fatal("interfered with configuration transaction")
			}
			if backend == "user" {
				ticket := selectedTicket(t, s, 2)
				if _, err := s.radioPreference(t.Context(), "disable_nr", ticket); err == nil || writes() != 2 || c.trial != nil {
					t.Fatal("permitted new trial during import")
				}
			}
		})
	}
}
