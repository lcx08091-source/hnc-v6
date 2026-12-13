//go:build linux && hnc_soak

package main

// 在单独的 go test 进程内执行，排除其他测试的 FD 和 goroutine 影响。
// HNC_SOAK=1h go test -tags hnc_soak -timeout 65m -count=1 -v -run '^TestSoakHTTP$' .
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type soakCounters struct{ requests, events, denied, logBytes, highMs atomic.Int64 }

func (z *soakCounters) Write(p []byte) (int, error) {
	z.logBytes.Add(int64(len(p)))
	return len(p), nil
}

type soakResource struct {
	FDs, Goroutines           int
	Heap, Disk, RSSKiB, CPUMs int64
}

func soakMeasure(dir string) (soakResource, error) {
	runtime.GC()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	fd, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return soakResource{}, err
	}
	var u syscall.Rusage
	if err = syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		return soakResource{}, err
	}
	r := soakResource{len(fd), runtime.NumGoroutine(), int64(mem.HeapAlloc), 0, u.Maxrss, (u.Stime.Nano() + u.Utime.Nano()) / 1e6}
	err = filepath.Walk(dir, func(_ string, st os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if st.Mode().IsRegular() {
			r.Disk += st.Size()
		}
		return nil
	})
	return r, err
}
func TestSoakHTTP(t *testing.T) {
	d, err := time.ParseDuration(os.Getenv("HNC_SOAK"))
	if err != nil || d < 10*time.Second || d > 24*time.Hour {
		t.Fatal("set HNC_SOAK to 10s..24h and run this test alone")
	}
	dir := t.TempDir()
	t.Setenv("HNC_SYS_NET", filepath.Join(dir, "net"))
	resetPairGuard(t)
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"auth_required":true,"devices":{},"blacklist":[]}`)
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "INACTIVE\n")
	devPath := filepath.Join(dir, "data", "devices.json")
	const mac = "02:00:00:00:00:62"
	rotate := func(i int) error {
		data := fmt.Sprintf(`{"%s":{"ip":"192.168.43.%d","online":true,"last_seen":%d}}`, mac, 10+i%10, time.Now().Unix())
		return writeFileAtomicWithPerm(devPath, []byte(data), 0600)
	}
	if err = rotate(0); err != nil {
		t.Fatal(err)
	}
	writePending(t, dir, "240620", "sidSoak620AB", time.Now().Unix()+120)
	var stats soakCounters
	// 真中间件输出经过计数器，不把测试身份、访问日志写到磁盘。
	w := log.Writer()
	log.SetOutput(&stats)
	defer log.SetOutput(w)
	s := newServer(dir)
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	client := ts.Client()
	client.Timeout = 6 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/pair/verify", strings.NewReader("pin=240620"))
	req.Header.Set("Origin", ts.URL)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound || len(res.Cookies()) != 1 {
		t.Fatalf("pair=%d cookies=%d", res.StatusCode, len(res.Cookies()))
	}
	cookie := res.Cookies()[0]
	request := func(path string, auth bool, status int) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+path, nil)
		r.Header.Set("Origin", ts.URL)
		if auth {
			r.AddCookie(cookie)
		}
		before := time.Now()
		resp, e := client.Do(r)
		if e != nil {
			return e
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			return fmt.Errorf("%s status=%d want %d", path, resp.StatusCode, status)
		}
		if path == "/api/events" {
			line, e := bufio.NewReader(resp.Body).ReadString('\n')
			if e != nil || strings.TrimSpace(line) != "event: changed" {
				return fmt.Errorf("bad event %q %v", line, e)
			}
			stats.events.Add(1)
			cancel()
		} else {
			b, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if e != nil || !json.Valid(b) {
				return fmt.Errorf("%s invalid json (%d bytes) %v", path, len(b), e)
			}
			if !auth {
				stats.denied.Add(1)
			} else if path == "/api/devices" && !bytes.Contains(b, []byte(mac)) {
				return fmt.Errorf("missing device after rotation")
			}
		}
		elapsed := time.Since(before).Milliseconds()
		for high := stats.highMs.Load(); elapsed > high && !stats.highMs.CompareAndSwap(high, elapsed); high = stats.highMs.Load() {
		}
		stats.requests.Add(1)
		return nil
	}
	start := time.Now()
	sample := func(tag string) soakResource {
		r, e := soakMeasure(dir)
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("%s utc=%s elapsed=%v requests=%d denied=%d sse=%d active=%d high_ms=%d middleware_log_bytes=%d %+v",
			tag, time.Now().UTC().Format(time.RFC3339), time.Since(start).Round(time.Millisecond), stats.requests.Load(), stats.denied.Load(), stats.events.Load(), sseConns.Load(), stats.highMs.Load(), stats.logBytes.Load(), r)
		return r
	}
	var baseline soakResource
	sample("start")
	interval := min(1*time.Minute, d/5)
	next := start.Add(interval)
	tick := time.NewTicker(350 * time.Millisecond)
	defer tick.Stop()
	for batch := 0; time.Since(start) < d; batch++ {
		if batch%5 == 0 {
			if e := rotate(batch / 5); e != nil {
				t.Fatal(e)
			}
		}
		paths := []string{"/api/devices", "/api/whoami", "/api/app_limits", "/api/dpi_state"}
		if batch%3 == 0 {
			paths = append(paths, "/api/events")
		}
		var wg sync.WaitGroup
		for _, path := range paths {
			wg.Go(func() {
				if e := request(path, true, 200); e != nil {
					t.Error(e)
				}
			})
		}
		if batch%10 == 0 {
			wg.Go(func() {
				if e := request("/api/devices", false, 401); e != nil {
					t.Error(e)
				}
			})
		}
		wg.Wait()
		if t.Failed() {
			return
		}
		if batch == 5 {
			baseline = sample("warm")
		}
		if time.Now().After(next) {
			sample("running")
			next = next.Add(interval)
		}
		<-tick.C
	}
	client.CloseIdleConnections()
	ts.Close()
	end := sample("closed")
	if stats.events.Load() == 0 || stats.denied.Load() == 0 || sseConns.Load() != 0 || baseline.FDs == 0 ||
		end.FDs > baseline.FDs+4 || end.Goroutines > baseline.Goroutines+6 || end.Heap > baseline.Heap+(8<<20) || end.Disk > baseline.Disk+(2<<20) {
		t.Fatalf("resource or request budget exceeded warm=%+v closed=%+v", baseline, end)
	}
}
