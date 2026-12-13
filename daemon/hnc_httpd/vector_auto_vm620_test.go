//go:build linux && hnc_kernel_vm

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

// 独立 QEMU 的两个 veth 终端。应答端只接收本夹具的固定地址和长度。
// 客户端持续产生约 60 kbit/s 的双向 UDP 流量，父进程停止它后不再发送。
func TestExpressAutoEndpoint620(t *testing.T) {
	requireHTTPLab(t)
	if os.Getenv("HNC_EXPRESS_LAB") != "voice" {
		t.Skip("仅用于自动护航来宾")
	}
	up := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 38120}
	peer := &net.UDPAddr{IP: net.ParseIP("192.168.43.5"), Port: 38121}
	packet := bytes.Repeat([]byte{0x6a}, 300)
	switch os.Getenv("HNC_EXPRESS_ENDPOINT") {
	case "upstream":
		c, err := net.ListenUDP("udp4", up)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Println("VOICE_READY")
		buf := make([]byte, len(packet)+1)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil || addr.String() != peer.String() || !bytes.Equal(packet, buf[:n]) {
				t.Fatalf("意外数据 %d %v %v", n, addr, err)
			}
			if n, err = c.WriteToUDP(packet, peer); err != nil || n != len(packet) {
				t.Fatal("应答", n, err)
			}
		}
	case "peer":
		c, err := net.DialUDP("udp4", peer, up)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		tk := time.NewTicker(40 * time.Millisecond)
		defer tk.Stop()
		buf := make([]byte, len(packet)+1)
		for i := 0; ; i++ {
			<-tk.C
			if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if n, err := c.Write(packet); err != nil || n != len(packet) {
				t.Fatal("请求", n, err)
			}
			if n, err := c.Read(buf); err != nil || !bytes.Equal(packet, buf[:n]) {
				t.Fatal("收包", n, err)
			}
			if i == 0 {
				fmt.Println("VOICE_READY")
			}
		}
	default:
		t.Skip("仅限来宾子进程")
	}
}

func launchVoiceEndpoint620(t *testing.T, ctx context.Context, name string) func() {
	t.Helper()
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", name, "/lab.test", "-test.run", "^TestExpressAutoEndpoint620$", "-test.timeout", "130s")
	cmd.Env = append(os.Environ(), "HNC_EXPRESS_ENDPOINT="+name)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stop)
	if msg, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || strings.TrimSpace(msg) != "VOICE_READY" {
		t.Fatal("终端未就绪", name, msg, err)
	}
	return stop
}

// 不开设备页。仅活动状态和采集锁用夹具，连接表、定时循环、HTTP、转发、队列、回读和冷却均实际执行。
func TestExpressAutoKernel620(t *testing.T) {
	requireHTTPLab(t)
	if os.Getenv("HNC_EXPRESS_LAB") != "voice" {
		t.Skip("需单独的自动护航来宾")
	}
	dir := os.Getenv("HNC_DIR")
	if dir != "/data/local/hnc" || !useNativeDataplane(dir) {
		t.Fatal("测试目录或数据面不符")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 145*time.Second)
	defer cancel()
	const acct = "/proc/sys/net/netfilter/nf_conntrack_acct"
	if err := os.WriteFile(acct, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if v, err := os.ReadFile(acct); err != nil || string(v) != "1\n" {
		t.Fatal("连接计数未启用", string(v), err)
	}
	writeFileT(t, filepath.Join(dir, "run", "local_admin.secret"), testAdminHexSecret+"\n")
	set := holdDPISession620(t, dir)
	set("ready", time.Now().UnixNano())
	old := activityNow()
	defer activityPublish(old)
	activityPublish(Activity{Known: true, HotspotActive: true, HotspotIface: "wlan2", ClientsOnline: 1, ScreenKnown: true, ScreenOn: false, WebUIActive: false, Level: lvlBackground})
	s := newServer(dir)
	s.signalCtl = nil
	server := httptest.NewServer(s.handler())
	defer server.Close()
	client := server.Client()
	client.Timeout = 10 * time.Second
	call := func(body string) map[string]any {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, server.URL+"/api/v6/express", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-HNC-Local-Admin", testAdminHexSecret)
		req.Header.Set("X-HNC-CSRF", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var row map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&row); err != nil || resp.StatusCode != 200 || row["ok"] != true {
			t.Fatal(resp.StatusCode, row, err)
		}
		return row
	}
	init := call(`{"enabled":true,"auto_detect":true,"forced_macs":[],"hold_after_end_sec":60,"bg_ceil_pct":85}`)
	if init["state"] != expressStateIdle || init["auto_detect"] != true {
		t.Fatal("起始状态", init)
	}
	e := s.v6State().express
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); e.runLoop(stop) }()
	defer func() { close(stop); <-done; e.WaitDataplaneIdle() }()
	idx := sysIfindex("wlan2")
	start := time.Now()
	// 只等状态转移，不主动调用 Step 或取设备快照。
	waitState := func(want string, limit time.Duration) time.Duration {
		t.Helper()
		until := time.Now().Add(limit)
		// Step 在解锁后才读接口并投递任务。此时队列可能仍为空，
		// 因此只查队列空闲会早于本次回执。仍以首次转移时刻核对冷却。
		var elapsed time.Duration
		var seq uint64
		for {
			e.mu.Lock()
			state, current, status := e.state, e.dpApplySeq, e.dpStatus
			e.mu.Unlock()
			if elapsed != 0 && (state != want || current != seq) {
				t.Fatalf("核验期间状态改变 %s/%d -> %s/%d", want, seq, state, current)
			}
			if time.Now().After(until) || ctx.Err() != nil {
				sn := conntrackSnapshot()
				t.Fatalf("未到 %s，状态=%v readable=%t acct=%t partial=%t err=%q rows=%d", want, call(""), sn.readable, sn.acct, sn.partial, sn.err, len(sn.entries))
			}
			if state == want {
				if elapsed == 0 {
					elapsed, seq = time.Since(start), current
					t.Logf("VOICE_DECISION %s seq=%d after=%v status=%s", state, seq, elapsed, status)
				}
				if status != "pending_sync" {
					break
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
		got := call("")
		classes, err := nlDumpHTBClassStats(idx)
		if err != nil {
			t.Fatal(err)
		}
		def, root := classes["1:9999"], classes["1:1"]
		_, has := classes["1:8010"]
		on := want != expressStateIdle
		pct, status, mode := uint64(100), "verified", "off"
		if on {
			pct, status, mode = 85, "partial", "down_only"
		}
		if got["state"] != want || got["active"] != on || got["bg_ceil_pct"] != float64(pct) || got["dataplane_status"] != status || got["dataplane_mode"] != mode || got["hold_after_end_sec"] != float64(60) {
			t.Fatalf("API 状态错误 %v", got)
		}
		if root.CeilBps == 0 || def.RateBps != def.CeilBps || def.CeilBps*100 != root.CeilBps*pct || has != on {
			t.Fatalf("内核读回错误 %s 根=%d 默认=%d/%d 护航=%t", want, root.CeilBps, def.RateBps, def.CeilBps, has)
		}
		for _, cmd := range []string{"iptables", "ip6tables"} {
			rules, err := exec.CommandContext(ctx, cmd, "-t", "mangle", "-S").CombinedOutput()
			hooks := strings.Count(string(rules), "-A FORWARD -j HNC_V6_EXPRESS")
			if err != nil || on && hooks != 1 || !on && hooks != 0 || strings.Contains(string(rules), "-A POSTROUTING -j HNC_V6_EXPRESS") {
				t.Fatalf("%s %s 护航入口错误 %v %s", want, cmd, err, rules)
			}
		}
		if want == expressStateActive {
			reasons, _ := got["escort_reasons"].(map[string]any)
			if len(reasons) != 1 || reasons[labMAC] != "live_call" {
				t.Fatalf("未由通话自动触发 %v", got)
			}
		}
		t.Logf("VOICE_STATE %s after=%v bg=%d%% root=%d default=%d class=%t api=%s/%s", want, elapsed, pct, root.CeilKbit, def.CeilKbit, has, status, mode)
		return elapsed
	}
	closeUp := launchVoiceEndpoint620(t, ctx, "upstream")
	closePeer := launchVoiceEndpoint620(t, ctx, "peer")
	active := waitState(expressStateActive, 40*time.Second)
	if active < 8*time.Second {
		t.Fatalf("确认窗口过短 %v", active)
	}
	before := labClassBytes(t, ctx, "8010")
	time.Sleep(2 * time.Second)
	after := labClassBytes(t, ctx, "8010")
	if after <= before {
		t.Fatalf("护航队列没有收到双向流中的下行包 %d/%d", before, after)
	}
	closePeer()
	closeUp()
	cool := waitState(expressStateCooldown, 24*time.Second)
	idle := waitState(expressStateIdle, 69*time.Second)
	// 冷却按最后一次肯定观测起算。默认每两秒巡检一次。
	if idle-active < 60*time.Second || idle-cool < 54*time.Second {
		t.Fatalf("冷却提前结束 active=%v cool=%v idle=%v", active, cool, idle)
	}
	t.Logf("VOICE_AUTOMATIC_VERIFIED forwarded=%d elapsed=%v", after-before, idle)
}
