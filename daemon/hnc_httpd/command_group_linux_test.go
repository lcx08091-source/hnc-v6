//go:build linux || android

package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

func TestCommandShutdown620(t *testing.T) {
	if d := os.Getenv("HNC_TEST_COMMAND_SHUTDOWN620"); d != "" {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGTERM)
		defer signal.Stop(signals)
		go runBin(d, "probe.sh", "first")
		if e := runBinDetached(d, "probe.sh", "async"); e != nil {
			t.Fatal(e)
		}
		select {
		case <-signals:
		case <-time.After(8 * time.Second):
			t.Fatal("no SIGTERM")
		}
		httpCommands.stop()
		httpCommands.wait()
		if rc, _ := runBin(d, "probe.sh", "late"); rc != 125 {
			t.Fatalf("script accepted while draining rc=%d", rc)
		}
		if err := runBinDetached(d, "probe.sh", "late"); err == nil {
			t.Fatal("async script accepted while draining")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if rc, _ := runBinContext(ctx, d, "probe.sh", "teardown"); rc != 0 {
			t.Fatalf("teardown rc=%d", rc)
		}
		return
	}
	dir := controlScript620(t, `echo $$ > "$HNC_DIR/run/$1"
[ "$1" = teardown ] && exit 0
exec sleep 12`)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCommandShutdown620$")
	cmd.Env = append(os.Environ(), "HNC_TEST_COMMAND_SHUTDOWN620="+dir)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := true
	pids := []int{}
	deadline := time.Now().Add(5 * time.Second)
	for _, name := range []string{"first", "async"} {
		var pid int
		for time.Now().Before(deadline) {
			b, _ := os.ReadFile(dir + "/run/" + name)
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			if pid > 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		pids = append(pids, pid)
		ready = ready && pid > 1
	}
	sigerr := cmd.Process.Signal(syscall.SIGTERM)
	waiterr := cmd.Wait()
	if !ready || sigerr != nil || waiterr != nil {
		t.Fatalf("ready=%t signal=%v wait=%v %s", ready, sigerr, waiterr, &output)
	}
	for _, pid := range pids {
		if _, e := os.Stat(fmt.Sprintf("/proc/%d", pid)); !os.IsNotExist(e) {
			t.Errorf("child %d not reaped: %v", pid, e)
		}
	}
	if _, e := os.Stat(dir + "/run/late"); !os.IsNotExist(e) {
		t.Fatal("started late command")
	}
	if _, e := os.Stat(dir + "/run/teardown"); e != nil {
		t.Error(e)
	}
}

func TestLogTargets620(t *testing.T) {
	dir := controlScript620(t, "exit 0")
	for _, name := range []string{"audit.log", "cleanup_async.log", "httpd.log"} {
		t.Run(name, func(t *testing.T) {
			target := filepath.Join(dir, "run", "unrelated")
			writeFileT(t, target, "original")
			p := filepath.Join(dir, "logs", name)
			for _, link := range []func(string, string) error{os.Symlink, os.Link, func(_, p string) error { return syscall.Mkfifo(p, 0600) }} {
				if e := link(target, p); e != nil {
					t.Fatal(e)
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					if name == "audit.log" {
						auditLog(dir, "test", "act", nil, "ok", "")
					}
					if name == "cleanup_async.log" {
						_ = runBinDetached(dir, "probe.sh")
					}
					if f, e := openHTTPLog(p); e == nil {
						f.Close()
						t.Errorf("accepted unsafe %s", name)
					}
				}()
				select {
				case <-done:
				case <-time.After(time.Second):
					f, _ := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
					if f != nil {
						defer f.Close()
					}
					t.Fatal("blocking log file")
				}
				if b, e := os.ReadFile(target); e != nil || string(b) != "original" {
					t.Fatalf("modified another file via %s", name)
				}
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestLogBounds620(t *testing.T) {
	d := controlScript620(t, "exit 0")
	var out bytes.Buffer
	h := accessLogWithLogger(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), log.New(&out, "", log.LstdFlags))
	req := httptest.NewRequest("GET", "http://local/aa%0Aextra/"+strings.Repeat("a", 128<<10), nil)
	for i := 0; i < 10; i++ {
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if out.Len() > 5120 || strings.Count(out.String(), "\n") != 10 {
		t.Fatalf("access log size=%d lines=%d", out.Len(), strings.Count(out.String(), "\n"))
	}
	params := map[string]string{}
	for i := 0; i < 200; i++ {
		params[fmt.Sprint(i, "\nkey")] = strings.Repeat("示", 199)
	}
	auditLog(d, "x\ny", "a\rb", params, "ok", "\x00bad\n\033")
	p := d + "/logs/audit.log"
	b, err := os.ReadFile(p)
	if err != nil || len(b) > 4096 || bytes.Count(b, []byte("\n")) != 1 || !utf8.Valid(b) || bytes.ContainsAny(b, "\x00\r\033") || !bytes.Contains(b, []byte("result=ok")) {
		t.Fatalf("invalid audit record len=%d err=%v", len(b), err)
	}
	if st, e := os.Stat(p); e != nil || st.Mode().Perm() != 0600 {
		t.Errorf("log mode: %v %v", st, e)
	}
}

func TestCommandTextBound620(t *testing.T) {
	d := controlScript620(t, `head -c 1023 /dev/zero | tr '\000' x; printf '测'; head -c 8388608 /dev/zero`)
	if rc, out := runBin(d, "probe.sh"); rc != 0 || out != strings.Repeat("x", 1023)+"..." || !utf8.ValidString(out) {
		t.Fatalf("rc=%d len=%d", rc, len(out))
	}
	if rc, out := runBinUnlimited(d, "probe.sh"); rc != 75 || len(out) > 64 {
		t.Fatalf("silently truncated export rc=%d len=%d", rc, len(out))
	}
}

func TestRestartCleanupDoesNotSkipHTTPDAsParent(t *testing.T) {
	for _, tc := range []struct {
		mode string
		run  func(string) actionResp
	}{
		{"restart", actionRestartService},
		{"safe_release", actionCleanupAll},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			// 子进程环境按白名单过滤。让脚本写出实际 PPID，在 Go 侧与持锁进程比较。
			dir := controlScript620(t, `cd "$HNC_DIR/run" || exit 1
printf '%s %s %s\n' "$PPID" "$#" "$1" > parent.tmp && mv parent.tmp cleanup_parent`)
			if err := os.Rename(filepath.Join(dir, "bin", "probe.sh"), filepath.Join(dir, "bin", "cleanup.sh")); err != nil {
				t.Fatal(err)
			}
			if result := tc.run(dir); !result.OK {
				t.Fatalf("cleanup not scheduled: %+v", result)
			}
			marker := filepath.Join(dir, "run", "cleanup_parent")
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				b, err := os.ReadFile(marker)
				if os.IsNotExist(err) {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				fields := strings.Fields(string(b))
				if len(fields) != 3 || fields[1] != "1" || fields[2] != tc.mode {
					t.Fatalf("invalid cleanup invocation: %q", b)
				}
				ppid, err := strconv.Atoi(fields[0])
				if err != nil || ppid <= 1 || ppid == os.Getpid() {
					t.Fatalf("expected a separate cleanup parent, got PPID=%q HTTPD=%d", fields[0], os.Getpid())
				}
				return
			}
			t.Fatal("cleanup script did not report its parent")
		})
	}
}
