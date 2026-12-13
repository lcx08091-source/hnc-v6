//go:build linux || android

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRescueData620(t *testing.T) {
	dir := controlScript620(t, "exit 0")
	source := dir + "/run/apk_domains.json"
	dest := dir + "/data/apk_domains.json"
	large := `{"domains":"` + strings.Repeat("a", 5<<20) + `"}`
	writeFileT(t, source, large)
	rescueRunTmpfs(dir)
	if b, e := os.ReadFile(dest); e != nil || !bytes.Equal(b, []byte(large)) {
		t.Errorf("incomplete structured JSON migrated: %d %v", len(b), e)
	}
	if _, err := os.Lstat(source); !os.IsNotExist(err) {
		t.Error("verified migration did not clear tmpfs")
	}
	for _, s := range []string{`{"changed":true}`, "{"} {
		writeFileT(t, source, s)
		rescueRunTmpfs(dir)
		if b, e := os.ReadFile(dest); e != nil || !bytes.Equal(b, []byte(large)) {
			t.Errorf("conflicting target overwritten: %d %v", len(b), e)
		}
		if b, e := os.ReadFile(source); e != nil || string(b) != s {
			t.Errorf("conflict deleted the only copy: %q %v", b, e)
		}
	}
	if e := os.Remove(dest); e != nil {
		t.Fatal(e)
	}
	rescueRunTmpfs(dir)
	if _, e := os.Lstat(dest); !os.IsNotExist(e) {
		t.Error("invalid partial source published")
	}
	writeFileT(t, source, `{"ok":true}`)
	writeFileT(t, dest, `{"ok":true}`)
	rescueRunTmpfs(dir)
	if _, e := os.Stat(source); !os.IsNotExist(e) {
		t.Fatal("after interrupted successful copy, source not retired")
	}
}

func TestRescuePaths620(t *testing.T) {
	d := controlScript620(t, "exit 0")
	other := t.TempDir()
	s := d + "/run/label_samples.20261213.jsonl"
	writeFileT(t, s, "{}\n")
	if err := os.Symlink(other, d+"/data/self_studio"); err != nil {
		t.Fatal(err)
	}
	special := d + "/run/app_labels_live.json"
	if e := syscall.Mkfifo(special, 0600); e != nil {
		t.Fatal(e)
	}
	writeFileT(t, other+"/keep", `{"ok":true}`)
	if e := os.Symlink(other+"/keep", d+"/run/apk_domains.json"); e != nil {
		t.Fatal(e)
	}
	rescueRunTmpfs(d)
	files, err := os.ReadDir(other)
	if err != nil || len(files) != 1 {
		t.Error("migrated into linked directory")
	}
	for _, p := range []string{s, special, d + "/run/apk_domains.json"} {
		if _, e := os.Lstat(p); e != nil {
			t.Errorf("%s lost: %v", p, e)
		}
	}
	if err := os.Remove(d + "/data/self_studio"); err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(s, s+".old"); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, s, "{\"new\":true}\n")
	if err := rescueMigrateOneFile(s, d+"/data/label_samples.20261213.jsonl", old); err == nil {
		t.Error("stale source identity accepted")
	}
	if _, err := os.Stat(s); err != nil {
		t.Fatal("deleted successor")
	}
}
func TestRescuePendingWrites620(t *testing.T) {
	dir := controlScript620(t, "exit 0")
	for _, name := range []string{"self_fg.20261213.jsonl.tmp.8888888", "label_samples.stats.json.tmp", fmt.Sprintf("ip_app_map.flat.tmp.%d.321", os.Getpid()), fmt.Sprintf("self_attrib.20261213.jsonl.tmp.%d", os.Getpid())} {
		p := filepath.Join(dir, "run", name)
		writeFileT(t, p, "writing")
		if strings.Contains(name, fmt.Sprintf(".tmp.%d", os.Getpid())) {
			aged := time.Now().Add(-time.Hour)
			if e := os.Chtimes(p, aged, aged); e != nil {
				t.Fatal(e)
			}
		}
		rescueRunTmpfs(dir)
		if r := actionCacheClear(dir); !r.OK {
			t.Fatal(r)
		}
		if b, e := os.ReadFile(p); e != nil || string(b) != "writing" {
			t.Errorf("lost writer %q", name)
		}
	}
}
func TestRescueOnlyEntry620(t *testing.T) {
	if dir := os.Getenv("HNC_TEST_RESCUE_ROOT620"); dir != "" {
		os.Args = []string{"hnc_httpd", "-hnc-dir", dir, "-rescue-run"}
		if extra := os.Getenv("HNC_TEST_RESCUE_ARG620"); extra != "" {
			os.Args = append(os.Args, extra)
		}
		main()
		return
	}
	dir := controlScript620(t, "exit 0")
	source := dir + "/run/apk_domains.json"
	writeFileT(t, source, `{"ok":true}`)
	invoke := func(want int, extra ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRescueOnlyEntry620$")
		cmd.Env = append(os.Environ(), "HNC_TEST_RESCUE_ROOT620="+dir)
		if len(extra) != 0 {
			cmd.Env = append(cmd.Env, "HNC_TEST_RESCUE_ARG620="+extra[0])
		}
		out, e := cmd.CombinedOutput()
		var ee *exec.ExitError
		if (want == 0 && e != nil) || (want != 0 && (!errors.As(e, &ee) || ee.ExitCode() != want)) {
			t.Fatalf("rescue expected=%d got=%v %.200s", want, e, out)
		}
	}
	lock, err := os.OpenFile(dir+"/run/httpd.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	for _, arg := range []string{"-cleanup-tun0", "-recover-backup", "-rollback-config=restore", "unexpected"} {
		invoke(65, arg)
	}
	invoke(75)
	if _, err := os.Stat(source); err != nil {
		t.Fatal("rescue raced with active server")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	invoke(0)
	invoke(0)
	if b, e := os.ReadFile(dir + "/data/apk_domains.json"); e != nil || string(b) != `{"ok":true}` {
		t.Fatal("missing migration")
	}
	if _, e := os.Stat(dir + "/run/httpd.pid"); !os.IsNotExist(e) {
		t.Fatal("started daemon")
	}
	if e := syscall.Mkfifo(source, 0600); e != nil {
		t.Fatal(e)
	}
	invoke(1)
}
