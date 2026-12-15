//go:build linux && hnc_kernel_vm

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// 在隔离来宾中模拟上行能力消失与恢复，保留已有双向限速。
// 真实处理函数写入队列，按方向核对内核读回和往返延迟。
func TestNetemCapabilityChange620(t *testing.T) {
	requireHTTPLab(t)
	dir := os.Getenv("HNC_DIR")
	if os.Getenv("HNC_EXPRESS_LAB") != "modes" || dir != "/data/local/hnc" || !useNativeDataplane(dir) {
		t.Fatal("wrong guest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	s := newServer(dir)
	s.signalCtl = nil
	writeFileT(t, filepath.Join(dir, "run/local_admin.secret"), testAdminHexSecret+"\n")
	handler := s.handler()
	f := filepath.Join(dir, "run/capabilities.json")
	raw, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	changeCaps := func(full bool) {
		var caps map[string]any
		if json.Unmarshal(raw, &caps) != nil {
			t.Fatal("bad caps")
		}
		caps["generated_at"] = time.Now().Unix()
		if !full {
			caps["ifb_supported"] = false
			caps["uplink_supported"] = false
			caps["uplink_mode"] = "none"
		}
		data, err := json.Marshal(caps)
		if err != nil {
			t.Fatal(err)
		}
		writeFileT(t, f, string(data))
	}
	call := func(action string, p map[string]string, partial bool) {
		now := time.Now()
		if err := os.Chtimes(filepath.Join(dir, "data/devices.json"), now, now); err != nil {
			t.Fatal(err)
		}
		p["mac"] = labMAC
		b, err := json.Marshal(actionReq{Action: action, Params: p})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/api/action", bytes.NewReader(b)).WithContext(ctx)
		req.RemoteAddr = "127.0.0.1:4203"
		req.Header.Set("X-HNC-Local-Admin", testAdminHexSecret)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HNC-CSRF", "1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		var a actionResp
		t.Logf("action=%s code=%d body=%s", action, w.Code, w.Body)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil || !a.OK {
			t.Fatal("HTTP action failed")
		}
		if partial {
			if a.Status != actionStatusPartial || a.Steps["down"] != "applied" || a.Steps["up"] != "unsupported" {
				t.Fatalf("expected down only: %+v", a)
			}
		} else if a.Status != actionStatusVerified && a.Status != actionStatusApplied {
			t.Fatalf("unexpected receipt %+v", a)
		}
	}
	run := func(cmd string, args ...string) string {
		b, err := exec.CommandContext(ctx, cmd, args...).CombinedOutput()
		if err != nil {
			t.Fatal(cmd, err, string(b))
		}
		return string(b)
	}
	check := func(phase string, down, up int) {
		for _, p := range []struct {
			iface string
			delay int
		}{{"wlan2", down}, {"ifb0", up}} {
			raw := run("tc", "qdisc", "show", "dev", p.iface)
			matches := 0
			for _, line := range strings.Split(raw, "\n") {
				if !strings.Contains(line, "parent 1:5 ") {
					continue
				}
				t.Logf("%s %s %s", phase, p.iface, line)
				matches++
				if p.delay > 0 {
					if !strings.Contains(line, fmt.Sprintf("delay %dms", p.delay)) || !strings.HasPrefix(line, "qdisc netem ") || strings.Contains(line, " loss ") {
						t.Fatalf("expected %dms, got %s", p.delay, line)
					}
				} else if strings.HasPrefix(line, "qdisc netem ") || strings.Contains(line, " delay ") || strings.Contains(line, " loss ") {
					t.Fatalf("residual effect: %s", line)
				}
			}
			if matches != 1 {
				t.Fatal(p.iface, "unexpected number of device leaves", matches)
			}
		}
		raw := run("ip", "netns", "exec", "upstream", "ping", "-n", "-c", "50", "-i", "0.03", "-W", "3", "192.168.43.5")
		var times []float64
		for _, line := range strings.Split(raw, "\n") {
			if _, s, ok := strings.Cut(line, "time="); ok && strings.HasPrefix(line, "64 bytes from ") {
				var n float64
				if _, err := fmt.Sscanf(s, "%f ms", &n); err != nil {
					t.Fatal(err)
				}
				times = append(times, n)
			}
		}
		sort.Float64s(times)
		if len(times) != 50 {
			t.Fatal("expected no loss", raw)
		}
		t.Logf("%s received=50 median=%.3f p10=%.3f p90=%.3f", phase, times[25], times[5], times[45])
		if times[25] < float64(down+up)-4 || times[25] > float64(down+up)+25 {
			t.Fatalf("unexpected median %v", times[25])
		}
	}
	call("rule_set", map[string]string{"rate_down": "2mbit", "rate_up": "1mbit"}, false)
	for i, full := range []bool{true, false, true} {
		changeCaps(full)
		call("delay_set", map[string]string{"delay_ms": "101", "jitter_ms": "0", "loss_pct": "0"}, !full)
		if full {
			check(fmt.Sprintf("full-%d", i), 51, 50)
		} else {
			check("egress", 101, 0)
		}
	}
	call("delay_clear", map[string]string{}, false)
	check("released", 0, 0)
	call("rule_clear", map[string]string{}, false)
}
