package ifacehint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBoundedHints(t *testing.T) {
	for _, name := range []string{"iface_detect.json", "hotspot_iface"} {
		for _, kind := range []string{"symlink", "oversized", "fifo"} {
			t.Run(name+"_"+kind, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, name)
				content := "ap7\n"
				if name == "iface_detect.json" {
					content = fmt.Sprintf(`{"schema":1,"iface":"ap7","ts":%d}`, tNow.Unix())
				}
				switch kind {
				case "symlink":
					write(t, dir, "outside", content)
					if err := os.Symlink("outside", path); err != nil {
						t.Fatal(err)
					}
				case "oversized":
					write(t, dir, name, content+strings.Repeat(" ", 256<<10))
				case "fifo":
					if err := syscall.Mkfifo(path, 0600); err != nil {
						t.Fatal(err)
					}
				}
				done := make(chan bool, 1)
				go func() {
					_, ok := Read(dir, tNow)
					_, _, bound := ReadAPBinding(dir, tNow, FreshWindow)
					done <- ok || bound
				}()
				select {
				case valid := <-done:
					if valid {
						t.Fatal("trusted a non-regular or oversized hint")
					}
				case <-time.After(time.Second):
					// Open the FIFO writer to release a regressed blocking
					// reader before reporting the failure.
					if kind == "fifo" {
						if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
							_ = os.Remove(path)
							_ = f.Close()
						}
					}
					t.Fatal("interface detector blocked")
				}
			})
		}
	}
}

func TestExplicitDetectorState(t *testing.T) {
	dir := t.TempDir()
	check := func(extra string, want string, valid bool) {
		t.Helper()
		write(t, dir, "iface_detect.json", fmt.Sprintf(`{"schema":1,"ts":%d,%s}`, tNow.Unix(), extra))
		got, ok := ReadDetectState(dir, tNow, FreshWindow)
		if got != want || ok != valid {
			t.Errorf("%s: got %q/%t, want %q/%t", extra, got, ok, want, valid)
		}
	}
	check(`"iface":""`, "", true)
	check(`"iface":"","method":"none","ipv4":"","candidates":["wlan0"]`, "", true)
	check(`"iface":"ap7","method":"scan","authoritative":false`, "ap7", true)
	for _, bad := range []string{`"missing":1`, `"iface":null`, `"iface":"ap0","iface":""`, `"iface":"","method":"scan"`, `"iface":"","ipv4":"10.0.0.1"`, `"iface":"../../wlan0"`, `"iface":"","authoritative":true`} {
		check(bad, "", false)
	}
}
