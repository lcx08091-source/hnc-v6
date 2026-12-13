package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func recoveryPath620(t *testing.T) (run, data, studio string) {
	t.Helper()
	root := t.TempDir()
	run, data, studio = filepath.Join(root, "run"), filepath.Join(root, "data"), output.SelfStudioDir(root)
	for _, d := range []string{run, data, studio} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return
}
func recoveryWrite620(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
}
func recoveryExpect620(t *testing.T, path, s string) {
	t.Helper()
	if b, err := os.ReadFile(path); err != nil || string(b) != s {
		t.Errorf("want %s preserved as %q, got %q, %v", filepath.Base(path), s, b, err)
	}
}
func recoveryAbsent620(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("unexpected path %q (%v)", filepath.Base(path), err)
	}
}
func recoveryAge620(t *testing.T, path string) {
	t.Helper()
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
}
func TestDpidRecoveryConflictAndRetry620(t *testing.T) {
	run, data, studio := recoveryPath620(t)
	today := time.Now().Format("20060102")
	for _, f := range []struct{ name, dir, body, conflict string }{
		{apkDomainsFile, data, "{\"apps\":{}}\n", "{}\n"},
		{"app_labels_live.json", data, "{\"label\":\"a\"}", "{}"},
		{"label_samples.stats.json", studio, "{\"n\":3}\n", "{}\n"},
		{"self_attrib." + today + ".jsonl", studio, "{\"ts\":1}\n", "{\"ts\":4}\n"},
		{"label_samples." + today + ".jsonl", studio, "{\"ts\":3}\n", "{}\n"},
		{"label_samples." + today + ".capped", studio, "1\n", "2\n"},
	} {
		t.Run(f.name, func(t *testing.T) {
			s, d := filepath.Join(run, f.name), filepath.Join(f.dir, f.name)
			recoveryWrite620(t, s, f.body)
			recoveryAge620(t, s)
			recoveryWrite620(t, d, f.conflict)
			rescueTmpfsRunDir(run, data)
			recoveryExpect620(t, s, f.body)
			recoveryExpect620(t, d, f.conflict)
			if err := os.Remove(d); err != nil {
				t.Fatal(err)
			}
			rescueTmpfsRunDir(run, data)
			recoveryExpect620(t, d, f.body)
			recoveryAbsent620(t, s)
			recoveryWrite620(t, s, f.body)
			rescueTmpfsRunDir(run, data)
			recoveryExpect620(t, d, f.body)
			recoveryAbsent620(t, s)
		})
	}
}

func TestDpidRecoveryRejectsUnsafeAndIncomplete620(t *testing.T) {
	run, data, studio := recoveryPath620(t)
	today := time.Now().Format("20060102")
	outside := filepath.Join(t.TempDir(), "outside.json")
	recoveryWrite620(t, outside, "{}")
	linked := filepath.Join(run, apkDomainsFile)
	if err := os.Symlink(outside, linked); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(run, "app_labels_live.json")
	if err := os.Link(outside, alias); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(run, "label_samples."+today+".jsonl")
	recoveryWrite620(t, bad, "{}\n{")
	blocked := filepath.Join(run, "self_attrib."+today+".jsonl")
	recoveryWrite620(t, blocked, "{}\n")
	if err := os.Mkdir(filepath.Join(studio, filepath.Base(blocked)), 0700); err != nil {
		t.Fatal(err)
	}
	rescueTmpfsRunDir(run, data)
	recoveryExpect620(t, blocked, "{}\n")
	recoveryExpect620(t, bad, "{}\n{")
	recoveryAbsent620(t, filepath.Join(studio, filepath.Base(bad)))
	for _, p := range []string{linked, alias, outside} {
		recoveryExpect620(t, p, "{}")
	}
	for _, p := range []string{linked, alias} {
		recoveryAbsent620(t, filepath.Join(data, filepath.Base(p)))
	}
}
func TestDpidRecoveryDirectoryOwnership620(t *testing.T) {
	for _, parent := range []bool{false, true} {
		run, data, studio := recoveryPath620(t)
		if err := os.Remove(studio); err != nil {
			t.Fatal(err)
		}
		replace := studio
		if parent {
			replace = data
			if err := os.Remove(data); err != nil {
				t.Fatal(err)
			}
		}
		outside := t.TempDir()
		if err := os.Symlink(outside, replace); err != nil {
			t.Fatal(err)
		}
		s := filepath.Join(run, "label_samples.stats.json")
		recoveryWrite620(t, s, "{}")
		rescueTmpfsRunDir(run, data)
		recoveryExpect620(t, s, "{}")
		if entries, err := os.ReadDir(outside); err != nil || len(entries) > 0 {
			t.Errorf("wrote through symlink %q: %v %v", replace, entries, err)
		}
	}
}
func TestDpidRecoveryTemporaryOwnership620(t *testing.T) {
	run, data, _ := recoveryPath620(t)
	preserve := []string{
		"unrelated.tmp", "unrelated.tmp.9999999.2", "dpi_alien.json.tmp",
		"dpid.state.tmp.99999999.1", "dpid.pid.tmp.0.1",
		"label_samples.20231342.jsonl", "self_attrib.invalid.jsonl",
		fmt.Sprintf("%s.tmp.%d.1", stateFileName, os.Getpid()),
		fmt.Sprintf("%s.tmp.%d", ipNameFileName, os.Getpid()),
		stateFileName + ".tmp.99999999.3",
	}
	for i, n := range preserve {
		p := filepath.Join(run, n)
		recoveryWrite620(t, p, "writing")
		if i+1 < len(preserve) {
			recoveryAge620(t, p)
		}
	}
	expired := time.Now().AddDate(0, 0, -output.SelfStudioLabelRetentionDays-2).Format("20060102")
	drop := []string{"self_attrib." + expired + ".jsonl", "label_samples." + expired + ".capped", stateFileName + ".tmp.99999999.2"}
	for _, n := range drop {
		p := filepath.Join(run, n)
		recoveryWrite620(t, p, "old")
		recoveryAge620(t, p)
	}
	rescueTmpfsRunDir(run, data)
	for _, n := range preserve {
		recoveryExpect620(t, filepath.Join(run, n), "writing")
	}
	for _, n := range drop {
		recoveryAbsent620(t, filepath.Join(run, n))
	}
}
