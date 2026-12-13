package alert

// 临时目录中的真实 flock 与文件替换，关闭系统通知。
import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const known620MAC = "02:aa:bb:cc:dd:ee"

func known620Env(t *testing.T) Config {
	t.Helper()
	cfg := NewConfig(t.TempDir())
	cfg.DisableNotify = true
	if err := os.MkdirAll(filepath.Dir(cfg.KnownDevicesPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.DevicesJSON, []byte(`{"02:aa:bb:cc:dd:ee":{"ip":"192.0.2.7"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestKnown620RejectsBrokenInput(t *testing.T) {
	for _, raw := range []string{"{", "null", "[]", `{"macs":null}`, `{"version":9,"macs":{}}`, `{"macs":{"02:aa:bb:cc:dd:ee":null}}`, `{"macs":{"02:aa:bb:cc:dd:ee":{"first_seen":-9}}}`, `{"macs":{"02:aa:bb:cc:dd:ee":{},"02-AA-BB-CC-DD-EE":{}}}`} {
		t.Run(raw, func(t *testing.T) {
			cfg := known620Env(t)
			if err := os.WriteFile(cfg.KnownDevicesPath, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if v := recover(); v != nil {
					t.Errorf("invalid ledger panicked: %v", v)
				}
			}()
			if err := MarkKnown(cfg, known620MAC); err == nil {
				t.Error("invalid ledger accepted")
			}
			if n, err := detectUnknownDevices(cfg, DefaultConfig()); err == nil || n != 0 {
				t.Error("detector treated corrupt ledger as empty", n, err)
			}
			if b, err := os.ReadFile(cfg.KnownDevicesPath); err != nil || string(b) != raw {
				t.Error("corrupt ledger overwritten", err)
			}
		})
	}
}

func TestKnown620RejectsBrokenLockOrLinks(t *testing.T) {
	for _, which := range []string{"lock", "link", "file_link"} {
		t.Run(which, func(t *testing.T) {
			cfg := known620Env(t)
			lock := filepath.Join(filepath.Dir(cfg.KnownDevicesPath), ".known_devices.lock")
			external := filepath.Join(t.TempDir(), "external")
			if err := os.WriteFile(external, []byte(`{"version":1,"macs":{}}`), 0600); err != nil {
				t.Fatal(err)
			}
			switch which {
			case "lock":
				if err := os.Mkdir(lock, 0700); err != nil {
					t.Fatal(err)
				}
			case "link":
				if err := os.Symlink(external, lock); err != nil {
					t.Fatal(err)
				}
			case "file_link":
				if err := os.Symlink(external, cfg.KnownDevicesPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := MarkKnown(cfg, known620MAC); err == nil {
				t.Fatal("lock failure allowed an unlocked write")
			}
			if fi, err := os.Lstat(cfg.KnownDevicesPath); which == "file_link" && (err != nil || fi.Mode()&os.ModeSymlink == 0) || which != "file_link" && !os.IsNotExist(err) {
				t.Fatal("link replaced or ledger created")
			}
		})
	}
}

func TestKnown620PreservesAdditionalFieldsAndNormalizesLegacy(t *testing.T) {
	cfg := known620Env(t)
	raw := `{"version":1,"unknown":7,"macs":{"02-AA-BB-CC-DD-EE":{"first_seen":32,"marked_known_at":44,"extra":"test"}}}`
	if err := os.WriteFile(cfg.KnownDevicesPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MarkKnown(cfg, "02:11:22:33:44:55"); err != nil {
		t.Fatal(err)
	}
	if err := MarkKnown(cfg, known620MAC); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(cfg.KnownDevicesPath)
	var v struct {
		Unknown int
		Macs    map[string]map[string]any
	}
	if err != nil || json.Unmarshal(b, &v) != nil {
		t.Fatal("unreadable ledger")
	}
	if v.Unknown != 7 || len(v.Macs) != 2 || v.Macs[known620MAC]["extra"] != "test" || v.Macs[known620MAC]["marked_known_at"] != float64(44) {
		t.Fatal("legacy state altered", string(b))
	}
}

func TestKnown620SerialWriters(t *testing.T) {
	if dir := os.Getenv("HNC_KNOWN_620_CHILD"); dir != "" {
		if !strings.HasPrefix(filepath.Base(filepath.Dir(dir)), "TestKnown620SerialWriters") {
			t.Fatal("invalid isolated directory")
		}
		cfg := NewConfig(dir)
		if err := MarkKnown(cfg, os.Getenv("HNC_KNOWN_620_MAC")); err != nil {
			t.Fatal(err)
		}
		return
	}
	cfg := known620Env(t)
	lock, err := os.OpenFile(filepath.Join(filepath.Dir(cfg.KnownDevicesPath), ".known_devices.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- MarkKnown(cfg, known620MAC) }()
	select {
	case err := <-done:
		t.Fatal("flock was ignored", err)
	case <-time.After(30 * time.Millisecond):
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestKnown620SerialWriters$")
			cmd.Env = append(os.Environ(), "HNC_KNOWN_620_CHILD="+cfg.HNCDir, fmt.Sprintf("HNC_KNOWN_620_MAC=02:aa:00:00:00:%02x", i))
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("child %d %s %v", i, b, err)
			}
		}(i)
	}
	wg.Wait()
	if n := len(loadKnownLedger(cfg.KnownDevicesPath).MACs); n != 7 {
		t.Fatalf("concurrent writes lost: %d", n)
	}
}

func TestKnown620LockWaitBounded(t *testing.T) {
	cfg := known620Env(t)
	f, err := os.OpenFile(filepath.Join(filepath.Dir(cfg.KnownDevicesPath), ".known_devices.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	done := make(chan error, 1)
	go func() { done <- MarkKnown(cfg, known620MAC) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("write without lock")
		}
		if _, err := os.Lstat(cfg.KnownDevicesPath); !os.IsNotExist(err) {
			t.Fatal("ledger changed while lock unavailable")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("lock wait unbounded")
	}
}

func TestKnown620PreservesInterleavedEdits(t *testing.T) {
	cfg := known620Env(t)
	if err := MarkKnown(cfg, known620MAC); err != nil {
		t.Fatal(err)
	}
	old, err := checkedKnownLedger(cfg.KnownDevicesPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := MarkKnown(cfg, "02:11:22:33:44:55"); err != nil {
		t.Fatal(err)
	}
	if err := saveKnownLedger(cfg.KnownDevicesPath, old); err == nil {
		t.Fatal("saved stale snapshot")
	}
	if err := RestoreKnown(cfg, map[string]*KnownDevice{known620MAC: nil}); err != nil {
		t.Fatal(err)
	}
	current, err := KnownDevices(cfg)
	if err != nil || len(current) != 1 || current["02:11:22:33:44:55"].MarkedKnownAt == 0 {
		t.Fatal("other user's update lost", current, err)
	}
	if st, err := os.Stat(cfg.KnownDevicesPath); err != nil || st.Mode().Perm()&0077 != 0 {
		t.Fatal("excessive permissions", st, err)
	}
}
