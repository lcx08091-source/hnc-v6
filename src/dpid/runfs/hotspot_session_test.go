//go:build linux

package runfs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// 旧目录可能保留上一次的映射。系统重启会清 PID，丢失锁时不能变成离线模式。
func TestInstalledHotspotWithoutLock620(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	for _, p := range []string{run, filepath.Join(dir, "data")} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(run, "ip_app_map.flat"), []byte("203.0.113.5\tvideo\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if v := HotspotSession(run); v != LegacySession {
		t.Fatalf("offline fixture: %q", v)
	}
	p := filepath.Join(dir, "data", "runtime_version")
	if err := os.WriteFile(p, []byte("6019302\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if v := HotspotSession(run); v != "" {
		t.Errorf("missing producer in installed tree accepted: %q", v)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("gone", p); err != nil {
		t.Fatal(err)
	}
	if v := HotspotSession(run); v != "" {
		t.Errorf("broken runtime marker accepted: %q", v)
	}
}

func TestHotspotSession620(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "dpid.lock")
	check := func(want string) {
		t.Helper()
		if got := HotspotSession(dir); got != want {
			t.Fatalf("session=%q, want %q", got, want)
		}
	}
	check("-")
	if err := os.WriteFile(filepath.Join(dir, "dpid.pid"), []byte("33\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("")
	const id = "1797218550000000123"
	const live = "HNC1 ready " + id + "\n"
	f, err := os.Create(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	for _, record := range []string{"", "HNC1 reset " + id + "\n", "HNC1 bogus " + id + "\n",
		live[:len(live)-1], live + "\n", live + live, live + "?", "HNC1 ready 9999999999999999999\n",
		"HNC1 ready 0797218550000000123\n", "HNC1 ready +797218550000000123\n",
		"HNC1 ready 17e7218550000000123\n", live} {
		if err := os.WriteFile(lock, []byte(record), 0600); err != nil {
			t.Fatal(err)
		}
		if record == live {
			check(id)
		} else {
			check("")
		}
	}
	alias := filepath.Join(dir, "other")
	if err := os.Link(lock, alias); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(alias, lock); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte(live), 0600); err != nil {
		t.Fatal(err)
	}
	check("") // 持锁者仍持有旧 inode，换入同样的行也必须拒绝。
}
