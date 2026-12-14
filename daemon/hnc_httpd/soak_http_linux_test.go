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

type soakCounters struct{ requests, events, denied, logBytes, highMs, outages, recoveries atomic.Int64 }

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
	// Linux 的 rusage.maxrss 在 ARMv7 上为 32 位，统一用 int64 记录 KiB。
	r := soakResource{len(fd), runtime.NumGoroutine(), int64(mem.HeapAlloc), 0, int64(u.Maxrss), (u.Stime.Nano() + u.Utime.Nano()) / 1e6}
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
	const named = "02:00:00:00:00:63"
	writeFileT(t, filepath.Join(dir, "data", "device_names.json"), `{"`+named+`":"只隐藏"}`)
	rotate := func(i int) error {
		data := fmt.Sprintf(`{"%s":{"ip":"192.168.43.%d","online":true,"last_seen":%d}}`, mac, 10+i%10, time.Now().Unix())
		return writeFileAtomicWithPerm(devPath, []byte(data), 0600)
	}
	if err = rotate(0); err != nil {
		t.Fatal(err)
	}
	writePending(t, dir, "240620", "sidSoak620AB", time.Now().Unix()+120)
	var stats soakCounters
	onlinePath := filepath.Join(dir, "run", "online_hours.jsonl")
	goodOnline := []byte(fmt.Sprintf("{\"day\":%q,\"mac\":%q,\"m\":5}\n", time.Now().Format("20060102"), mac))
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
	// 每两分钟在读请求之间替换一次临时规则。核对旧确认被拒绝、
	// 新确认只影响当前页面。走实际鉴权与审计，不安装或下发网络规则。
	confirmations := 0
	confirm := func() {
		t.Helper()
		exchange := func(method, path string, body []byte, expected int, result any) {
			t.Helper()
			r, e := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
			if e != nil {
				t.Fatal(e)
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", ts.URL)
			r.Header.Set("X-HNC-CSRF", "1")
			r.AddCookie(cookie)
			res, e := client.Do(r)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			raw, e := io.ReadAll(io.LimitReader(res.Body, 1<<20))
			if e != nil || res.StatusCode != expected || json.Unmarshal(raw, result) != nil {
				t.Fatalf("清理复核 %s HTTP %d 要求 %d，读取错误 %v", path, res.StatusCode, expected, e)
			}
			stats.requests.Add(1)
		}
		snapshot := func() string {
			t.Helper()
			var page struct {
				Revision string           `json:"cleanup_revision"`
				Devices  []map[string]any `json:"devices"`
			}
			exchange("GET", "/api/devices", nil, 200, &page)
			for _, row := range page.Devices {
				if row["mac"] == named && row["hostname"] == "只隐藏" && row["online"] == false && row["cleanup_has_entry"] == false && len(page.Revision) == 64 {
					return page.Revision
				}
			}
			t.Fatal("离线备注或确认值丢失")
			return ""
		}
		action := func(rev string, code int) actionResp {
			body, e := json.Marshal(actionReq{Action: "cleanup_offline_confirmed", Params: map[string]string{
				"targets": named, "revision": rev, "include_rules": "0",
			}})
			if e != nil {
				t.Fatal(e)
			}
			var result actionResp
			exchange("POST", "/api/action", body, code, &result)
			return result
		}
		old := snapshot()
		rules := fmt.Sprintf(`{"auth_required":true,"devices":{},"blacklist":[],"stale_rule_ttl_days":%d}`, 30+confirmations%2)
		if err := writeFileAtomicWithPerm(filepath.Join(dir, "data", "rules.json"), []byte(rules), 0600); err != nil {
			t.Fatal(err)
		}
		if stale := action(old, 409); stale.OK || stale.Error != "conflict" {
			t.Fatal("接受了过期确认", stale)
		}
		rev := snapshot()
		response := action(rev, 200)
		var result offlineCleanupResult
		if rev == old || !response.OK || response.Status != "verified" || json.Unmarshal([]byte(response.Detail), &result) != nil ||
			!result.OK || result.RulesRemoved != 0 || result.Removed != 1 || len(result.Hidden) != 1 || result.Hidden[0] != named || snapshot() != rev {
			t.Fatal("清理确认或回读不一致", response)
		}
		confirmations++
	}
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
			} else if path == "/api/online_hours" || path == "/api/usage_month" || path == "/api/stats?range=today" {
				var payload struct {
					OK        bool                      `json:"ok"`
					Available bool                      `json:"available"`
					State     string                    `json:"data_status"`
					Minutes   map[string]map[string]int `json:"online_min"`
				}
				if json.Unmarshal(b, &payload) != nil || payload.OK != (status == 200) || payload.Available != payload.OK {
					return fmt.Errorf("%s 统计可用性不符", path)
				}
				switch {
				case status == 503:
					if payload.State != "unavailable" || payload.Minutes != nil {
						return fmt.Errorf("故障时暴露旧分钟")
					}
					stats.outages.Add(1)
				case path == "/api/online_hours":
					minutes := 0
					for _, v := range payload.Minutes[mac] {
						minutes += v
					}
					if payload.State != "ok" || minutes != 5 {
						return fmt.Errorf("统计恢复时未读回确切分钟")
					}
					stats.recoveries.Add(1)
				case payload.State != "empty":
					return fmt.Errorf("%s 空记录误报 %s", path, payload.State)
				}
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
		t.Logf("%s utc=%s elapsed=%v requests=%d denied=%d sse=%d active=%d high_ms=%d middleware_log_bytes=%d unavailable=%d recovered=%d %+v",
			tag, time.Now().UTC().Format(time.RFC3339), time.Since(start).Round(time.Millisecond), stats.requests.Load(), stats.denied.Load(), stats.events.Load(), sseConns.Load(), stats.highMs.Load(), stats.logBytes.Load(), stats.outages.Load(), stats.recoveries.Load(), r)
		return r
	}
	var baseline soakResource
	sample("start")
	interval := min(1*time.Minute, d/5)
	next := start.Add(interval)
	tick := time.NewTicker(350 * time.Millisecond)
	defer tick.Stop()
	// 如果预算在故障批次中耗尽，仍执行紧随其后的恢复批次并读回正确分钟数。
	// 不再注入新故障，最多多跑一个批次，保留实际运行时长。
	for batch := 0; time.Since(start) < d || batch%30 == 1; batch++ {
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
		// 故障和恢复各在一个并发批次内执行。只操作临时目录，不能更改真实设备文件。
		if phase := batch % 30; phase < 2 {
			online, code := goodOnline, http.StatusOK
			if phase == 0 {
				online, code = []byte("{\n"), http.StatusServiceUnavailable
			}
			if err := writeFileAtomicWithPerm(onlinePath, online, 0600); err != nil {
				wg.Wait()
				t.Fatal(err)
			}
			wg.Go(func() {
				if e := request("/api/online_hours", true, code); e != nil {
					t.Error(e)
				}
			})
			wg.Go(func() {
				if e := request("/api/usage_month", true, 200); e != nil {
					t.Error(e)
				}
			})
			wg.Go(func() {
				if e := request("/api/stats?range=today", true, 200); e != nil {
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
		if batch%343 == 2 {
			confirm()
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
	t.Logf("旧确认拒绝、当前确认通过、再次回读成功的完整组数 %d", confirmations)
	if confirmations == 0 {
		t.Fatal("未完成清理确认回读")
	}
	if stats.outages.Load() == 0 || stats.outages.Load() != stats.recoveries.Load() || stats.events.Load() == 0 || stats.denied.Load() == 0 || sseConns.Load() != 0 || baseline.FDs == 0 ||
		end.FDs > baseline.FDs+4 || end.Goroutines > baseline.Goroutines+6 || end.Heap > baseline.Heap+(8<<20) || end.Disk > baseline.Disk+(2<<20) {
		t.Fatalf("resource or request budget exceeded warm=%+v closed=%+v", baseline, end)
	}
}
