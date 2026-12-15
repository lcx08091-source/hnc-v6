package notify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func installDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"data", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPreferencesRoundTrip(t *testing.T) {
	dir := installDir(t)
	c, r, err := Load(dir)
	if err != nil || c != Defaults() || r == "" {
		t.Fatal(c, r, err)
	}
	c.Enabled = false
	c.Mode = "shell"
	next, err := Save(dir, r, c)
	if err != nil || next == r {
		t.Fatal(next, err)
	}
	if _, err := Save(dir, r, Defaults()); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if got, rev, err := Load(dir); got != c || rev != next || err != nil {
		t.Fatal(got, rev, err)
	}
	path := filepath.Join(dir, "data", "notifications.json")
	f, err := os.Stat(path)
	if err != nil || f.Mode().Perm() != 0600 {
		t.Fatal(f, err)
	}
	b, _ := json.Marshal(c)
	for _, bad := range []string{"{}", "null", string(b) + "{}", strings.Replace(string(b), "false", "null", 1), strings.Replace(string(b), "shell", "bad", 1), strings.Replace(string(b), "23", "24", 1), strings.Replace(string(b), "{", `{"mode":"auto",`, 1), strings.Replace(string(b), "{", `{"future":true,`, 1), strings.Replace(string(b), "online", "onLINE", 1), strings.Replace(string(b), `"quiet_end":7`, `"quiet_end":null`, 1)} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Load(dir); err == nil {
			t.Fatalf("accepted %s", bad)
		}
		if _, err := Save(dir, next, c); err == nil {
			t.Fatalf("clobbered %s", bad)
		}
		if got, _ := os.ReadFile(path); string(got) != bad {
			t.Fatal("damaged original")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "other"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(dir, r, c); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestSelection(t *testing.T) {
	c := Defaults()
	if c.Online || c.Offline || c.Network {
		t.Fatal("noisy events must be opt-in")
	}
	for h := 0; h < 24; h++ {
		if (c.selectCategory("quota", h) != "") != (h >= 7 && h < 23) {
			t.Fatal(h)
		}
	}
	c.QuietStart, c.QuietEnd = 9, 16
	for h := 0; h < 24; h++ {
		if (c.selectCategory("quota", h) == "") != (h >= 9 && h < 16) {
			t.Fatal(h)
		}
	}
	c.QuietEnd = c.QuietStart
	c.Online, c.Offline, c.Network = true, true, true
	for k := range bodies {
		if k != "test" && c.selectCategory(k, 9) != k {
			t.Fatal(k)
		}
	}
	if c.selectCategory("unknown_online", 10) != "unknown" {
		t.Fatal("lost higher priority")
	}
	c.Unknown = false
	if c.selectCategory("unknown_online", 10) != "online" || c.selectCategory("unknown", 10) != "" {
		t.Fatal("fallback")
	}
	c.Enabled = false
	for k := range bodies {
		if c.selectCategory(k, 10) != "" {
			t.Fatal(k)
		}
	}
}

func waitIdle(t *testing.T, d *dispatcher) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		d.mu.Lock()
		idle := !d.running
		d.mu.Unlock()
		if idle {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("worker did not exit")
}

func TestCoalescedDelivery(t *testing.T) {
	dir := installDir(t)
	c, r, _ := Load(dir)
	c.QuietStart = c.QuietEnd
	c.Mode = "shell"
	c.Network = true
	rev, err := Save(dir, r, c)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	unblock := make(chan struct{})
	var tags []string
	d := dispatcher{send: func(ctx context.Context, mode, tag, title, body string) Result {
		if mode != "shell" || title != "HNC" || body == "" {
			t.Error(mode, title, body)
		}
		tags = append(tags, tag)
		if tag == "hnc_quota" {
			entered <- struct{}{}
			<-unblock
		}
		return Result{"unconfirmed", "shell", "no receipt"}
	}}
	d.enqueue(event{dir, "quota"})
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("not sent")
	}
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Go(func() {
			for _, k := range []string{"quota", "network", "security", "online", "test", "bad"} {
				d.enqueue(event{dir, k})
			}
		})
	}
	wg.Wait()
	// 慢命令等待期间关掉一个类别，后续已排队的事件应按最新配置处理。
	c.Security = false
	if _, err := Save(dir, rev, c); err != nil {
		t.Fatal(err)
	}
	close(unblock)
	waitIdle(t, &d)
	d.enqueue(event{dir, "quota"})
	waitIdle(t, &d)
	if strings.Join(tags, ",") != "hnc_quota,hnc_network" {
		t.Fatal(tags)
	}
	got := Last(dir)
	if got == nil || got.Category != "network" || got.Status != "unconfirmed" || got.Via != "shell" {
		t.Fatalf("last: %+v", got)
	}
	if f, err := os.Stat(filepath.Join(dir, "run", "notification_last.json")); err != nil || f.Mode().Perm() != 0600 {
		t.Fatal(f, err)
	}
}
