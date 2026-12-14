//go:build linux && hnc_kernel_vm

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	ipv6LabClient = "2001:db8:1::5"
	ipv6LabSize   = 512 << 10
)

// 从 peer 发往 upstream 的实际转发流量。在接收端计时，排除本地 TCP 发送缓冲。
func TestLimitIPv6Endpoint620(t *testing.T) {
	requireHTTPLab(t)
	addr := net.JoinHostPort(ipv6LabClient, "19095")
	switch os.Getenv("HNC_IPV6_ENDPOINT") {
	case "peer":
		listener, err := net.Listen("tcp6", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		fmt.Println("IPV6_READY")
		payload := bytes.Repeat([]byte{0x53}, ipv6LabSize)
		for range 4 {
			c, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			if err := c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var trigger [1]byte
			if _, err := io.ReadFull(c, trigger[:]); err != nil {
				t.Fatal(err)
			}
			if n, err := c.Write(payload); err != nil || n != len(payload) {
				t.Fatal(n, err)
			}
			if _, err := io.ReadFull(c, trigger[:]); err != nil {
				t.Fatal(err)
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
		}
	case "upstream":
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("2001:db8:2::2")}}
		c, err := d.Dial("tcp6", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, ipv6LabSize)
		start := time.Now()
		if _, err := c.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		if !bytes.Equal(buf, bytes.Repeat([]byte{0x53}, ipv6LabSize)) {
			t.Fatal("IPv6 payload mismatch")
		}
		if _, err := c.Write([]byte{2}); err != nil {
			t.Fatal(err)
		}
		fmt.Println("IPV6_ELAPSED_NS", elapsed.Nanoseconds())
	default:
		t.Skip("isolated IPv6 helper")
	}
}

// 首次启用和重复提交均应在返回成功时具备 IFB 源地址分类，不能等待看门狗或下一次全量恢复。
func TestLimitIPv6Upload620(t *testing.T) {
	requireHTTPLab(t)
	dir := os.Getenv("HNC_DIR")
	if os.Getenv("HNC_EXPRESS_LAB") != "ipv6" {
		t.Skip("requires a fresh ipv6 fixture")
	}
	if dir != "/data/local/hnc" || !useNativeDataplane(dir) || os.Getenv("HNC_TEST_MODE") != "" {
		t.Fatal("unexpected dataplane")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	endpoint := func(role string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "ip", "netns", "exec", role, "/lab.test", "-test.run", "^TestLimitIPv6Endpoint620$", "-test.timeout", "3m")
		cmd.Env = append(os.Environ(), "HNC_IPV6_ENDPOINT="+role)
		return cmd
	}
	peer := endpoint("peer")
	peer.Stderr = os.Stderr
	out, err := peer.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if peer.ProcessState == nil {
			_ = peer.Process.Kill()
			_ = peer.Wait()
		}
	}()
	if s, err := bufio.NewReader(out).ReadString('\n'); err != nil || strings.TrimSpace(s) != "IPV6_READY" {
		t.Fatal(s, err)
	}
	transfer := func(phase string) float64 {
		t.Helper()
		data, err := endpoint("upstream").CombinedOutput()
		var ns int64
		if n, e := fmt.Sscanf(string(data), "IPV6_ELAPSED_NS %d", &ns); err != nil || e != nil || n != 1 || ns <= 0 {
			t.Fatalf("%s: %v %s", phase, err, data)
		}
		rate := ipv6LabSize * 8e3 / float64(ns)
		t.Logf("IPV6_UP %s bytes=%d ns=%d Mbps=%.3f", phase, ipv6LabSize, ns, rate)
		return rate
	}
	if transfer("baseline") <= 2.5 {
		t.Fatal("insufficient unlimited IPv6 baseline")
	}
	writeFileT(t, filepath.Join(dir, "run/local_admin.secret"), testAdminHexSecret+"\n")
	s := newServer(dir)
	s.signalCtl = nil
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	apply := func(action string) {
		t.Helper()
		now := time.Now()
		if err := os.Chtimes(filepath.Join(dir, "data/devices.json"), now, now); err != nil {
			t.Fatal(err)
		}
		p := map[string]string{"mac": labMAC}
		if action == "rule_set" {
			p["rate_down"], p["rate_up"] = "2mbit", "1mbit"
		}
		body, err := json.Marshal(actionReq{Action: action, Params: p})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, "POST", srv.URL+"/api/action", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-HNC-Local-Admin", testAdminHexSecret)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HNC-CSRF", "1")
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var a actionResp
		if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
			t.Fatal(err)
		}
		t.Logf("HTTP %s %d %+v", action, res.StatusCode, a)
		if res.StatusCode != 200 || !a.OK || (a.Status != actionStatusApplied && a.Status != actionStatusVerified) {
			t.Fatal("incomplete operation", a)
		}
		if action == "rule_set" && (a.Steps["readback"] != actionStepVerified || (a.Steps["up"] != actionStepApplied && a.Steps["up"] != actionStepVerified)) {
			t.Fatal("missing uplink receipt", a)
		}
	}
	ifb, err := net.InterfaceByName("ifb0")
	if err != nil {
		t.Fatal(err)
	}
	wlan, err := net.InterfaceByName("wlan2")
	if err != nil {
		t.Fatal(err)
	}
	read := func(idx int, clear bool) (uint64, int) {
		wantSrc, wantDst := ipv6LabClient, ""
		wantRate := uint64(1000)
		if idx == wlan.Index {
			wantSrc, wantDst = "", ipv6LabClient
			wantRate = 2000
		}
		t.Helper()
		filters, err := readDeviceRootFilters(idx)
		if err != nil {
			t.Fatal(err)
		}
		matches := 0
		for _, f := range filters {
			if f.ClassID != 0x10005 {
				continue
			}
			if clear {
				t.Fatalf("device filter survived clear: %+v", f)
			}
			if f.Kind == "u32" && f.Protocol == rtnlEthPIPv6 && f.Priority == 205 && f.Source == wantSrc && f.Destination == wantDst && f.Handle != 0 && !f.Hash && !f.HasActions {
				matches++
			}
		}
		classes, err := nlDumpHTBClassStats(idx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := classes["1:1"]; !ok {
			t.Fatal("missing root or incomplete class dump")
		}
		st, ok := classes["1:5"]
		if clear {
			if ok {
				t.Fatal("device class survived clear", st)
			}
		} else if !ok || !st.ByteStatsPresent || st.Parent != "1:1" || uint64(st.CeilKbit) != wantRate {
			t.Fatal("unverified device class", idx, st)
		}
		return st.SentBytes, matches
	}
	for _, phase := range []string{"first", "repeat"} {
		apply("rule_set")
		before, initial := read(ifb.Index, false)
		_, dnStart := read(wlan.Index, false)
		rate := transfer(phase)
		_, dnEnd := read(wlan.Index, false)
		t.Logf("IPV6_AP %s matches=%d/%d", phase, dnStart, dnEnd)
		after, final := read(ifb.Index, false)
		t.Logf("IPV6_IFB %s matches=%d/%d bytes=%d/%d", phase, initial, final, before, after)
		if dnStart != 1 || dnEnd != 1 {
			t.Fatalf("%s: IPv6 download classifier was deferred or duplicated", phase)
		}
		if initial != 1 || final != 1 || after < before+ipv6LabSize || rate < 0.7 || rate > 1.15 {
			t.Fatalf("%s: IPv6 upload disagrees with accepted rule", phase)
		}
	}
	apply("rule_clear")
	read(ifb.Index, true)
	read(wlan.Index, true)
	if transfer("cleared") <= 2.5 {
		t.Fatal("upload still throttled after clear")
	}
	if err := peer.Wait(); err != nil {
		t.Fatal(err)
	}
	t.Log("IPV6_LIMIT_VERIFIED first repeat clear")
}
