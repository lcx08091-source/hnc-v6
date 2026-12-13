package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestLoopbackRecoversFromBusyPort(t *testing.T) {
	held, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	stop, ended := make(chan struct{}), make(chan struct{})
	srv := &http.Server{Addr: held.Addr().String(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/probe" {
			t.Error("unexpected path")
		}
		_, _ = w.Write([]byte("recovered"))
	})}
	first, ready := make(chan error, 2), make(chan struct{}, 1)
	var once sync.Once
	go func() {
		defer close(ended)
		serveLoopback(stop, srv, func(network, addr string) (net.Listener, error) {
			ln, e := net.Listen(network, addr)
			once.Do(func() { first <- e })
			if e == nil {
				select {
				case ready <- struct{}{}:
				default:
				}
			}
			return ln, e
		})
	}()
	t.Cleanup(func() { _ = srv.Close() })
	select {
	case e := <-first:
		if !errors.Is(e, syscall.EADDRINUSE) {
			t.Fatalf("bind result: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first listen timed out")
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-ended:
		t.Fatal("listener gave up")
	case <-time.After(3 * time.Second):
		t.Fatal("never recovered")
	}
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get("http://" + srv.Addr + "/probe")
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(b) != "recovered" || resp.StatusCode != 200 {
		t.Fatalf("probe: %q %v", b, err)
	}
	close(stop)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-ctx.Done():
		t.Fatal("listener did not stop")
	}
	check, err := net.Listen("tcp4", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = check.Close()
}

func TestLoopbackStopDuringBackoff(t *testing.T) {
	stop, done := make(chan struct{}), make(chan struct{})
	n := 0
	go func() {
		defer close(done)
		serveLoopback(stop, &http.Server{}, func(string, string) (net.Listener, error) {
			n++
			if n == 1 {
				close(stop)
			}
			return nil, syscall.EADDRINUSE
		})
	}()
	select {
	case <-done:
		if n != 1 {
			t.Fatalf("retries after stop: %d", n)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown stuck in backoff")
	}
}

func TestPrivateRuntimeFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "keep")
	writeFileT(t, target, "do not replace")
	pid, logpath := filepath.Join(dir, "httpd.pid"), filepath.Join(dir, "httpd.log")
	for _, f := range []string{pid, logpath} {
		if err := os.Symlink(target, f); err != nil {
			t.Fatal(err)
		}
	}
	if f, err := openHTTPLog(logpath); err == nil {
		_ = f.Close()
		t.Fatal("followed log symlink")
	}
	drop, err := publishHTTPPID(pid)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(pid)
	if err != nil || strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("pid %q %v", data, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "do not replace" {
		t.Fatal("followed pid symlink")
	}
	if err := writeFileAtomicWithPerm(pid, []byte("123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	drop()
	if b, _ := os.ReadFile(pid); string(b) != "123\n" {
		t.Fatal("deleted another process pid")
	}
	drop, err = publishHTTPPID(pid)
	if err != nil {
		t.Fatal(err)
	}
	drop()
	if _, err = os.Stat(pid); !os.IsNotExist(err) {
		t.Fatalf("own PID remains: %v", err)
	}
}
