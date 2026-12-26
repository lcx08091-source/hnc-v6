//go:build linux && hnc_kernel_vm

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// 只测试完全隔离的 QEMU 来宾。TC、veth、IFB、防火墙、HTTP 和数据传输均走实际路径。
// 设备发现使用固定配置，不能代表 Android 热点、无线固件或硬件卸载。
const labMAC = "02:5a:00:00:00:05"

func labAddr() string {
	if os.Getenv("HNC_EXPRESS_LAB") == "clients" && os.Getenv("HNC_LAB_CLIENT") == "peer2" {
		return "192.168.43.6:19091"
	}
	return "192.168.43.5:19091"
}

func requireHTTPLab(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile("/proc/cmdline")
	outer, _ := os.Readlink("/proc/1/ns/net")
	inner, _ := os.Readlink("/proc/self/ns/net")
	if err != nil || os.Getenv("HNC_HTTP_LAB") != "1" || !strings.Contains(string(data), "hnc_tc_lab=1") || inner == "" || outer == inner {
		t.Skip("requires test/sim/run_http_tc_lab.sh in the dedicated QEMU guest")
	}
}

func labRequireEOF(t *testing.T, c net.Conn) {
	t.Helper()
	var extra [1]byte
	if n, err := c.Read(extra[:]); n != 0 || err != io.EOF {
		t.Fatalf("LAN close: expected EOF, got n=%d err=%v", n, err)
	}
}

// 传输结束后由接收端确认，测速区间包括接收时间，排除 TCP 本地缓冲的假吞吐。
func TestHTTPTCPeer(t *testing.T) {
	requireHTTPLab(t)
	if os.Getenv("HNC_LAB_PEER") != "1" {
		t.Skip("helper")
	}
	tcp, err := net.Listen("tcp4", labAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", labAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var buffer [64]byte
		for {
			n, addr, err := udp.ReadFrom(buffer[:])
			if err != nil {
				return
			}
			if n == 1 {
				if _, err = udp.WriteTo(buffer[:n], addr); err != nil {
					return
				}
			}
		}
	}()
	fmt.Println("PEER_READY")
	for {
		c, e := tcp.Accept()
		if e != nil {
			t.Fatal(e)
		}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		var h [5]byte
		if _, e = io.ReadFull(c, h[:]); e != nil {
			t.Fatal(e)
		}
		mode := os.Getenv("HNC_EXPRESS_LAB")
		if (h[0] == 'd' || h[0] == 'u') && (mode == "sustained" || mode == "clients") {
			labStream(t, c, h[0], true)
			c.Close()
			continue
		}
		count := int(binary.BigEndian.Uint32(h[1:]))
		if count < 1 || count > 4<<20 {
			t.Fatal("peer: unexpected transfer size", count)
		}
		switch h[0] {
		case 'D', 'L':
			_, e = io.CopyN(io.Discard, c, int64(count))
			if e == nil {
				_, e = c.Write([]byte{'K'})
			}
			if e == nil && h[0] == 'L' {
				// 对端先发 FIN。网关回 FIN 已穿过 wlan2 后，才通过独立管道通知主测试。
				if err := c.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				labRequireEOF(t, c)
				fmt.Println("LAN_CLOSED")
			}
		case 'U':
			_, e = c.Write(make([]byte, count))
		default:
			t.Fatal("bad transfer direction")
		}
		c.Close()
		if e != nil {
			t.Fatal(e)
		}
	}
}

// 单条持续满载的 TCP 流。以接收端读完首段为计时起点，排除握手、
// 令牌桶初始突发及慢启动。发送端以接收端返回的时长结算，不计本地缓存。
func labStream(t *testing.T, c net.Conn, direction byte, peer bool) (float64, time.Duration) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(75 * time.Second))
	// 各自按目标速率预热约 4 s，再测约 40 s。
	down, up := 250_000, 125_000
	if os.Getenv("HNC_EXPRESS_LAB") == "clients" && os.Getenv("HNC_LAB_CLIENT") == "peer" {
		down, up = 1_000_000, 1_500_000
	}
	bps := down
	if direction == 'u' {
		bps = up
	}
	warm, payload := bps*4, bps*40
	var elapsed int64
	if peer == (direction == 'd') {
		if _, err := io.CopyN(io.Discard, c, int64(warm)); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := io.CopyN(io.Discard, c, int64(payload)); err != nil {
			t.Fatal(err)
		}
		elapsed = time.Since(start).Nanoseconds()
		if err := binary.Write(c, binary.BigEndian, elapsed); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err := c.Write(make([]byte, warm+payload)); err != nil {
			t.Fatal(err)
		}
		if err := binary.Read(c, binary.BigEndian, &elapsed); err != nil {
			t.Fatal(err)
		}
	}
	span := time.Duration(elapsed)
	if span < 30*time.Second || span > 60*time.Second {
		t.Fatalf("steady %c receiver duration outside 30–60 s: %s", direction, span)
	}
	rate := float64(payload*8) / span.Seconds() / 1e6
	if !peer {
		t.Logf("steady %c warmup=%d measured=%d elapsed=%s delivered=%.3f Mbps", direction, warm, payload, span, rate)
	}
	return rate, span
}

func labTransfer(t *testing.T, direction byte, size int) float64 {
	t.Helper()
	conn, e := net.DialTimeout("tcp4", labAddr(), 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	var h [5]byte
	h[0] = direction
	binary.BigEndian.PutUint32(h[1:], uint32(size))
	start := time.Now()
	if _, e = conn.Write(h[:]); e != nil {
		t.Fatal(e)
	}
	if direction == 'D' || direction == 'L' {
		if _, e = conn.Write(make([]byte, size)); e != nil {
			t.Fatal(e)
		}
		ack := []byte{0}
		if _, e = io.ReadFull(conn, ack); e != nil || ack[0] != 'K' {
			t.Fatalf("down transfer verification err=%v ack=%q", e, ack)
		}
	} else if _, e = io.CopyN(io.Discard, conn, int64(size)); e != nil {
		t.Fatal(e)
	}
	span := time.Since(start)
	if direction == 'L' {
		// 先收对端 FIN 再关闭本端，避免最后一个 LAN ACK 落入后续 WAN 计量区间。
		labRequireEOF(t, conn)
	}
	rate := float64(size*8) / span.Seconds() / 1e6
	t.Logf("TCP %c bytes=%d elapsed=%s delivered=%.3f Mbps", direction, size, span, rate)
	return rate
}
func labMedianRTT(t *testing.T, loss bool) time.Duration {
	t.Helper()
	c, err := net.DialTimeout("udp4", labAddr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var times []time.Duration
	for i := 0; i < 9; i++ {
		start := time.Now()
		timeout := time.Second
		if loss {
			timeout = 250 * time.Millisecond
		}
		// 写入与等待回显各用自己的时限。来宾被抢占时不能在真正发送前就消耗丢包观察窗口。
		if err := c.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Write([]byte{byte(i)}); err != nil || n != 1 {
			t.Fatalf("UDP 写入序号 %d 长度 %d err=%v", i, n, err)
		}
		if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			t.Fatal(err)
		}
		var b [2]byte
		n, err := c.Read(b[:])
		if err != nil {
			if x, ok := err.(net.Error); loss && ok && x.Timeout() {
				continue
			}
			t.Fatal(err)
		}
		if n != 1 || b[0] != byte(i) {
			t.Fatal("invalid echo", n, b)
		}
		times = append(times, time.Since(start))
	}
	t.Logf("UDP received=%d/9 rtt=%s", len(times), times)
	if loss {
		if len(times) != 0 {
			t.Fatal("100% loss allowed packets")
		}
		return 0
	}
	if len(times) != 9 {
		t.Fatal("lost UDP packet without simulated loss")
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	return times[len(times)/2]
}

// 真正从上游网络空间穿过 FORWARD。网关到客户端与客户端在同一子网，
// 全量重放后该流量会进入 1:fffe 局域网直通类，不可用来证明公网限速。
func TestHTTPTCUpstream(t *testing.T) {
	requireHTTPLab(t)
	mode := os.Getenv("HNC_LAB_TEST")
	if mode == "" {
		t.Skip("helper")
	}
	ips, err := net.InterfaceByName("remote0")
	if err != nil || ips == nil {
		t.Fatal("not in isolated upstream namespace")
	}
	var value float64
	var elapsed time.Duration
	switch mode {
	case "rtt", "loss":
		value = float64(labMedianRTT(t, mode == "loss"))
	case "down-steady", "up-steady":
		c, err := net.DialTimeout("tcp4", labAddr(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte{mode[0], 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		value, elapsed = labStream(t, c, mode[0], false)
	case "down":
		value = labTransfer(t, 'D', 768<<10)
	case "up":
		value = labTransfer(t, 'U', 512<<10)
	default:
		t.Fatal("unrecognized lab mode")
	}
	fmt.Printf("UPSTREAM_RESULT %.9f %d\n", value, elapsed)
}

func labWAN(t *testing.T, ctx context.Context, kind string) float64 {
	t.Helper()
	value, _ := labWANFor(t, ctx, "peer", kind)
	return value
}

func labWANFor(t *testing.T, ctx context.Context, client, kind string) (float64, time.Duration) {
	t.Helper()
	timeout := "38s"
	if strings.HasSuffix(kind, "-steady") {
		timeout = "85s"
	}
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", "upstream", "/lab.test", "-test.v", "-test.run", "^TestHTTPTCUpstream$", "-test.timeout", timeout)
	cmd.Env = append(os.Environ(), "HNC_LAB_TEST="+kind, "HNC_LAB_CLIENT="+client)
	raw, err := cmd.CombinedOutput()
	t.Logf("WAN %s %s: %s", kind, client, raw)
	if err != nil {
		t.Fatalf("WAN %s failed: %v", kind, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		var value float64
		var elapsed time.Duration
		if n, e := fmt.Sscanf(line, "UPSTREAM_RESULT %f %d", &value, &elapsed); n == 2 && e == nil {
			return value, elapsed
		}
	}
	t.Fatal("missing WAN result")
	return 0, 0
}

func labHTBBytes(t *testing.T, dev, class string, want uint64) uint64 {
	t.Helper()
	idx, err := nlIfaceIndexByName(dev)
	if err != nil {
		t.Fatal(err)
	}
	classes, err := nlDumpHTBClassStats(idx)
	if _, root := classes["1:1"]; err != nil || !root {
		t.Fatalf("missing %s class dump: %v", dev, err)
	}
	st, ok := classes[class]
	if want == 0 && !ok {
		t.Logf("HTB %s %s absent", dev, class)
		return 0
	}
	if !ok || want == 0 || st.Parent != "1:1" || !st.ByteStatsPresent ||
		st.RateBps != want || st.CeilBps != want {
		t.Fatalf("%s %s expected %d B/s, got %+v", dev, class, want, st)
	}
	t.Logf("HTB %s %s B/s=%d bytes=%d packets=%d ceil_B/s=%d", dev, class, st.RateBps, st.SentBytes, st.SentPkts64, st.CeilBps)
	return st.SentBytes
}

func labLossDrops(t *testing.T, ctx context.Context, class string) uint64 {
	t.Helper()
	raw, err := exec.CommandContext(ctx, "tc", "-s", "qdisc", "show", "dev", "wlan2").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "qdisc ") {
			found = strings.HasPrefix(line, "qdisc netem ") && strings.Contains(line, "parent "+class+" ") && strings.Contains(line, "loss 100%")
		} else if found {
			if _, counters, ok := strings.Cut(line, "(dropped "); ok {
				var n uint64
				if _, err := fmt.Sscanf(counters, "%d", &n); err == nil {
					return n
				}
			}
		}
	}
	t.Fatalf("无可核验的下行丢弃计数 %s", raw)
	return 0
}

func labLANClass(t *testing.T, ctx context.Context) uint64 {
	t.Helper()
	return labClassBytes(t, ctx, "fffe")
}

func labClassBytes(t *testing.T, ctx context.Context, minor string) uint64 {
	t.Helper()
	raw, err := exec.CommandContext(ctx, "tc", "-s", "class", "show", "dev", "wlan2").CombinedOutput()
	if err != nil {
		t.Fatal("LAN class dump", err)
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "class ") {
			found = strings.HasPrefix(line, "class htb 1:"+minor+" parent 1:1 ")
		}
		if !found {
			continue
		}
		var n uint64
		if count, err := fmt.Sscanf(strings.TrimSpace(line), "Sent %d bytes", &n); count == 1 && err == nil {
			return n
		}
	}
	t.Fatal("class counters not found", minor, string(raw))
	return 0
}

// AOSP tc 显示 60.0ms 15.0ms，较新的 iproute2 显示 60ms 15ms。
// 只接受该方向的目标设备叶子。其它类的延迟不能充当补偿成功的证据。
func labDelayRestored(raw, handle string) bool {
	return labDelayMatched(raw, handle, 15*time.Millisecond)
}

func labDelayMatched(raw, handle string, jitter time.Duration) bool {
	found := false
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "qdisc" {
			continue
		}
		if fields[2] != handle {
			continue
		}
		if found || fields[1] != "netem" {
			return false
		}
		var parent, delay bool
		for i, token := range fields {
			switch token {
			case "parent":
				if parent || i+1 >= len(fields) || fields[i+1] != "1:5" {
					return false
				}
				parent = true
			case "loss":
				// 预期没有丢包，恢复前强制注入了 100% 丢包。
				return false
			case "delay":
				if delay || i+2 >= len(fields) {
					return false
				}
				d, de := time.ParseDuration(fields[i+1])
				j, je := time.ParseDuration(fields[i+2])
				if de != nil || je != nil || d != 60*time.Millisecond || j != jitter {
					return false
				}
				delay = true
			}
		}
		if !parent || !delay {
			return false
		}
		found = true
	}
	return found
}

func TestLabDelayReadback(t *testing.T) {
	const target = "qdisc netem 3005: parent 1:5 limit 100 delay 60ms 15ms 25%"
	for _, line := range []string{target, strings.Replace(target, "60ms 15ms", "60.0ms  15.0ms", 1)} {
		if !labDelayRestored("qdisc htb 1: root\n"+line+"\n", "3005:") {
			t.Errorf("valid queue rejected: %s", line)
		}
	}
	for _, line := range []string{
		strings.Replace(target, "3005:", "4005:", 1),
		strings.Replace(target, "1:5 ", "1:50 ", 1),
		strings.Replace(target, "60ms", "60us", 1),
		strings.Replace(target, "15ms", "15.1ms", 1),
		strings.Replace(target, "15ms", "15msx", 1),
		strings.Replace(target, "delay 60ms 15ms", "delay 60ms", 1),
		target + " loss 100%", target + " loss 1%", target + "\n" + target,
	} {
		if labDelayRestored(line, "3005:") {
			t.Errorf("wrong queue accepted: %s", line)
		}
	}
}

func TestHTTPTCKernel(t *testing.T) {
	requireHTTPLab(t)
	dir := os.Getenv("HNC_DIR")
	if dir != "/data/local/hnc" || !useNativeDataplane(dir) {
		t.Fatal("invalid lab", dir)
	}
	writeFileT(t, filepath.Join(dir, "run", "local_admin.secret"), testAdminHexSecret+"\n")
	// 在隔离来宾保留真实持锁者变更，区分并行任务争用和未成功释放。仅记录操作名。
	done := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		last := ""
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				b, _ := os.ReadFile(filepath.Join(dir, "run/tc_action.lock/owner"))
				if owner := string(b); owner != last {
					fields := strings.Fields(owner)
					if len(fields) > 1 {
						t.Logf("queue owner %s at %v", fields[1], time.Now().UTC())
					}
					last = owner
				}
			}
		}
	}()
	defer func() { close(stop); <-done }()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	clients := []string{"peer"}
	if os.Getenv("HNC_EXPRESS_LAB") == "clients" {
		clients = append(clients, "peer2")
	}
	var lanPeer *bufio.Reader
	for _, name := range clients {
		peer := exec.CommandContext(ctx, "ip", "netns", "exec", name, "/lab.test", "-test.run", "^TestHTTPTCPeer$", "-test.timeout", "6m")
		peer.Env = append(os.Environ(), "HNC_LAB_PEER=1", "HNC_LAB_CLIENT="+name)
		peer.Stderr = os.Stderr
		out, err := peer.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if e := peer.Start(); e != nil {
			t.Fatal(e)
		}
		defer func() { _ = peer.Process.Kill(); _ = peer.Wait() }()
		status := bufio.NewReader(out)
		if name == "peer" {
			lanPeer = status
		}
		ready, e := status.ReadString('\n')
		if e != nil || strings.TrimSpace(ready) != "PEER_READY" {
			t.Fatal("cannot start peer", name, ready, e)
		}
	}
	s := newServer(dir)
	s.signalCtl = nil
	server := httptest.NewServer(s.handler())
	defer server.Close()
	client := server.Client()
	client.Timeout = 130 * time.Second
	call := func(path string, body []byte, dst any, want int) {
		t.Helper()
		method := "GET"
		if body != nil {
			method = "POST"
		}
		req, e := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("X-HNC-Local-Admin", testAdminHexSecret)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-HNC-CSRF", "1")
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if e != nil || resp.StatusCode != want || json.Unmarshal(b, dst) != nil {
			t.Fatalf("request %s %s: HTTP %d %s error %v", path, body, resp.StatusCode, b, e)
		}
	}
	request := func(path string, body []byte, dst any) {
		t.Helper()
		call(path, body, dst, http.StatusOK)
	}
	act := func(name string, pairs ...string) actionResp {
		t.Helper()
		params := map[string]string{"mac": labMAC}
		for i := 0; i < len(pairs); i += 2 {
			params[pairs[i]] = pairs[i+1]
		}
		body, _ := json.Marshal(map[string]any{"action": name, "params": params})
		var a actionResp
		request("/api/action", body, &a)
		t.Logf("HTTP %s %v => %+v", name, pairs, a)
		if !a.OK || a.Status == actionStatusPartial || a.Status == actionStatusFailed || a.Status == actionStatusUnsupported {
			t.Fatalf("incomplete operation %+v", a)
		}
		return a
	}
	refreshDevices := func(raw string) {
		t.Helper()
		writeFileT(t, filepath.Join(dir, "data", "devices.json"), raw)
	}
	const live = `{"02:5a:00:00:00:05":{"mac":"02:5a:00:00:00:05","ip":"192.168.43.5","iface":"wlan2","online":true}}`
	if os.Getenv("HNC_EXPRESS_LAB") == "distribution" {
		labNetemDistribution620(t, ctx, func(action string, pairs ...string) actionResp {
			refreshDevices(live)
			return act(action, pairs...)
		})
		return
	}
	restore := func(count int) {
		t.Helper()
		var res struct {
			OK     bool                  `json:"ok"`
			Report V6NativeRestoreReport `json:"report"`
		}
		request("/api/v6/native_subtrees", []byte(`{"action":"full_restore"}`), &res)
		t.Logf("RESTORE %+v", res)
		if !res.OK || !res.Report.Complete || !res.Report.FirewallUpdated || len(res.Report.Warnings) > 0 || res.Report.DevicesRestored != count {
			t.Fatalf("unexpected full replay %+v", res)
		}
		var got struct {
			Last V6NativeRestoreReport `json:"last_restore"`
		}
		request("/api/v6/native_subtrees", nil, &got)
		if !got.Last.Complete || got.Last.RestoredAtMs != res.Report.RestoredAtMs || got.Last.DevicesRestored != count {
			t.Fatalf("stale receipt %+v", got)
		}
	}
	inspect := func(want string) DataplaneDeviceEntry {
		t.Helper()
		var r DataplaneVerifyReport
		request("/api/dataplane_verify", nil, &r)
		if !r.OK || !r.HotspotActive || r.Iface != "wlan2" || len(r.Devices) != 1 || r.Devices[0].Verdict != want {
			t.Fatalf("diagnostic expected %s got %+v", want, r)
		}
		d := r.Devices[0]
		t.Logf("REPORT %s/%s d=%d u=%d kernel=%d/%d", d.Verdict, d.ReasonCode, d.DownDeltaBytes, d.UpDeltaBytes, d.DownKernelCeilKbps, d.UpKernelCeilKbps)
		return d
	}
	forward := func(blocked bool) {
		t.Helper()
		for _, tc := range [][3]string{{"ping", "198.51.100.2", "iptables"}, {"ping6", "2001:db8:2::2", "ip6tables"}} {
			cmd := exec.CommandContext(ctx, "ip", "netns", "exec", "peer", tc[0], "-c", "2", "-W", "1", "-q", tc[1])
			b, err := cmd.CombinedOutput()
			t.Logf("forward %s blocked=%t %s err=%v", tc[1], blocked, b, err)
			if !blocked {
				if err != nil || !strings.Contains(string(b), ", 0% packet loss") {
					t.Fatalf("forwarding unavailable %s", tc[1])
				}
				continue
			}
			if err == nil || !strings.Contains(string(b), "100% packet loss") {
				t.Fatal("forwarding should be blocked", tc[1])
			}
			stats, err := exec.CommandContext(ctx, tc[2], "-vnxL", "HNC_CTRL").CombinedOutput()
			t.Logf("blocked counters %s: %s", tc[2], stats)
			hit := false
			for _, line := range strings.Split(string(stats), "\n") {
				cols := strings.Fields(line)
				if len(cols) > 2 && cols[0] != "0" && cols[2] == "DROP" && strings.Contains(strings.ToLower(line), labMAC) {
					hit = true
				}
			}
			if err != nil || !hit {
				t.Fatal("unverified packet loss", err)
			}
		}
	}
	peerIP := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "ip", append([]string{"-n", "peer"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("来宾对端 %v %v %s", args, err, out)
		}
	}
	disconnect := func() {
		t.Helper()
		peerIP("link", "set", "dev", "eth0", "down")
		for _, family := range []string{"-4", "-6"} {
			if out, err := exec.CommandContext(ctx, "ip", family, "neigh", "flush", "dev", "wlan2").CombinedOutput(); err != nil {
				t.Fatalf("清理隔离邻居 %s %v", out, err)
			}
		}
		refreshDevices("{}")
		time.Sleep(2100 * time.Millisecond)
		if out, err := exec.CommandContext(ctx, "ip", "neigh", "show").CombinedOutput(); err != nil || bytes.Contains(bytes.ToLower(out), []byte(labMAC)) {
			t.Fatalf("来宾对端仍有邻居证据 %s %v", out, err)
		}
	}
	reconnect := func() {
		t.Helper()
		peerIP("link", "set", "dev", "eth0", "up")
		peerIP("addr", "replace", "192.168.43.5/24", "dev", "eth0")
		peerIP("route", "replace", "198.51.100.0/24", "via", "192.168.43.1")
		peerIP("-6", "addr", "replace", "2001:db8:1::5/64", "dev", "eth0", "nodad")
		peerIP("-6", "route", "replace", "2001:db8:2::/64", "via", "2001:db8:1::1")
		refreshDevices(live)
		forward(false)
	}
	finishCleanup := func() {
		t.Helper()
		for i := 0; i < 2; i++ {
			if a := act("cleanup_rules"); a.Status != "verified" {
				t.Fatal("cleanup not verified", a)
			}
		}
		forward(false)
	}
	forward(false)
	if os.Getenv("HNC_EXPRESS_LAB") == "clients" {
		devices, err := os.ReadFile(filepath.Join(dir, "data", "devices.json"))
		if err != nil {
			t.Fatal(err)
		}
		labTwoClients(t, ctx, func(action string, pairs ...string) actionResp {
			refreshDevices(string(devices))
			return act(action, pairs...)
		})
		finishCleanup()
		t.Log("CLIENTS_OK")
		return
	}
	if os.Getenv("HNC_EXPRESS_LAB") == "sustained" {
		unlimited := func() {
			t.Helper()
			down, up := labWAN(t, ctx, "down"), labWAN(t, ctx, "up")
			if down < 4 || up < 4 {
				t.Fatalf("insufficient uncontrolled bandwidth down=%.3f up=%.3f", down, up)
			}
		}
		counters := func(dev string, want uint64) uint64 {
			t.Helper()
			return labHTBBytes(t, dev, "1:5", want)
		}
		unlimited()
		refreshDevices(live)
		act("rule_set", "rate_down", "8mbit", "rate_up", "12mbit")
		counters("wlan2", 1_000_000)
		counters("ifb0", 1_500_000)
		refreshDevices(live)
		act("rule_set", "rate_down", "2mbit", "rate_up", "1mbit")
		measure := func(side, dev string, rate, payload uint64) float64 {
			t.Helper()
			before := counters(dev, rate)
			delivered := labWAN(t, ctx, side+"-steady")
			after := counters(dev, rate)
			if after < before+payload {
				t.Fatalf("%s missing bytes, before=%d after=%d payload=%d", side, before, after, payload)
			}
			t.Logf("COUNT %s payload_with_warmup=%d htb=%d", side, payload, after-before)
			return delivered
		}
		down := measure("down", "wlan2", 250000, 11_000_000)
		up := measure("up", "ifb0", 125000, 5_500_000)
		refreshDevices(live)
		act("rule_clear")
		counters("wlan2", 0)
		counters("ifb0", 0)
		unlimited()
		finishCleanup()
		if down < 1.8 || down > 2.2 || up < 0.9 || up > 1.1 {
			t.Fatalf("analyze sustained rates down=%.3f up=%.3f Mbps", down, up)
		}
		t.Logf("SUSTAINED_OK down=%.3f/2 up=%.3f/1 Mbps", down, up)
		return
	}
	// 超时恢复使用独立来宾，留足两次真实硬中断和重放的时间。
	if os.Getenv("HNC_OFFLINE_LAB") == "1" {
		refreshDevices(live)
		a := act("rule_set", "rate_down", "3mbit", "rate_up", "2mbit")
		if a.Status != actionStatusApplied || a.stepState("down") != actionStepApplied || a.stepState("up") != actionStepApplied {
			t.Fatalf("测试前双向限速未下发 %+v", a)
		}
		labOfflineRecovery(t, ctx, dir, call, disconnect, reconnect)
		finishCleanup()
		t.Log("OFFLINE_RECOVERY_KERNEL_OK")
		return
	}
	rtt := func() time.Duration { return time.Duration(labWAN(t, ctx, "rtt")) }
	base := rtt()
	freeDown := labWAN(t, ctx, "down")
	freeUp := labWAN(t, ctx, "up")
	if freeDown < 4 || freeUp < 2 {
		t.Fatalf("baseline insufficient %.3f/%.3f", freeDown, freeUp)
	}
	// 操作实际 HTTP、xtables 和 HTB。来宾无已验证 clsact 早打标，
	// 因此必须同时看到下行实包和上行未确认，不能因为存在 IFB 通过。
	express := func(enabled bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"forced_macs": []string{labMAC}, "auto_detect": false, "enabled": enabled})
		var pending, got map[string]any
		request("/api/v6/express", body, &pending)
		s.v6State().express.WaitDataplaneIdle()
		request("/api/v6/express", nil, &got)
		t.Logf("EXPRESS %t -> %v/%v/%v", enabled, got["dataplane_status"], got["dataplane_mode"], got["dataplane_detail"])
		if got["active"] != enabled || enabled && (got["dataplane_status"] != "partial" || got["dataplane_mode"] != "down_only") ||
			!enabled && (got["dataplane_status"] != "verified" || got["dataplane_mode"] != "off") {
			t.Fatalf("unexpected express result %+v, POST=%+v", got, pending)
		}
		for _, bin := range []string{"iptables", "ip6tables"} {
			rules, err := exec.CommandContext(ctx, bin, "-t", "mangle", "-S").CombinedOutput()
			if err != nil || strings.Contains(string(rules), "-A POSTROUTING -j HNC_V6_EXPRESS") || strings.Contains(string(rules), "-A FORWARD -j HNC_V6_EXPRESS") != enabled {
				t.Fatal(bin, err, string(rules))
			}
		}
	}
	express(true)
	// 模拟 Android 重置防火墙但当前队列仍存在。恢复只确认有实据的方向。
	for _, bin := range []string{"iptables", "ip6tables"} {
		if b, e := exec.CommandContext(ctx, bin, "-t", "mangle", "-D", "FORWARD", "-j", "HNC_V6_EXPRESS").CombinedOutput(); e != nil {
			t.Fatal(bin, e, string(b))
		}
	}
	var partial struct {
		OK     bool                  `json:"ok"`
		Report V6NativeRestoreReport `json:"report"`
	}
	call("/api/v6/native_subtrees", []byte(`{"action":"full_restore"}`), &partial, http.StatusInternalServerError)
	t.Logf("RESTORE EXPRESS %+v", partial)
	if partial.OK || partial.Report.Complete || !strings.Contains(strings.Join(partial.Report.Warnings, " "), errExpressDownOnly.Error()) {
		t.Fatalf("unexpected restore when early marking unavailable %+v", partial)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); !os.IsNotExist(err) {
		t.Fatalf("stable capacity limit scheduled full replay: %v", err)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if b, e := exec.CommandContext(ctx, bin, "-t", "mangle", "-C", "FORWARD", "-j", "HNC_V6_EXPRESS").CombinedOutput(); e != nil {
			t.Fatal("missing restored hook", bin, e, string(b))
		}
	}
	beforeExp := labClassBytes(t, ctx, "8010")
	labWAN(t, ctx, "down")
	afterExp := labClassBytes(t, ctx, "8010")
	if afterExp <= beforeExp {
		t.Fatalf("Express no classified traffic, bytes=%d", afterExp)
	}
	t.Logf("EXPRESS forwarded bytes=%d", afterExp-beforeExp)
	express(false)
	// 来宾 veth 不是 Android mq 驱动，仅注入降级标记。配置、应用、
	// 冷缓存重放、内核读回与上游传输均走真实路径。
	refreshDevices(live)
	downIndex := sysIfindex("wlan2")
	if downIndex <= 0 {
		t.Fatal("热点接口没有索引")
	}
	qosMarkerPath := filepath.Join(dir, "run", "tc_qos_fallback")
	writeFileT(t, qosMarkerPath, fmt.Sprintf("root_htb wlan2 %d\n", downIndex))
	saved := act("qos_set", "mode", "precise", "scale", "75")
	if saved.Status != actionStatusPendingSync || saved.Steps["config"] != actionStepVerified {
		t.Fatalf("校准设置误报已应用 %+v", saved)
	}
	for _, name := range []string{"tc_qos_mode", "tc_qos_scale"} {
		if err := os.Remove(filepath.Join(dir, "run", name)); err != nil {
			t.Fatal(err)
		}
	}
	var cfg configResp
	request("/api/config", nil, &cfg)
	if !cfg.QosFallback || !cfg.TcQosScaleExplicit || cfg.TcQosScale != 75 || cfg.TcQosMode != "precise" {
		t.Fatal("冷启动的持久化校准或归属错误", cfg.QosFallback, cfg.TcQosScaleExplicit, cfg.TcQosScale, cfg.TcQosMode)
	}
	act("rule_set", "rate_down", "2mbit", "rate_up", "1mbit")
	restore(1)
	cal := inspect("idle")
	if cal.DownLimitMbps != 2 || cal.DownCalibratedKbps != 1500 || cal.DownScalePercent != 75 || cal.DownKernelCeilKbps != 1500 || cal.UpKernelCeilKbps != 1000 {
		t.Fatalf("校准与实际内核上限不符 %+v", cal)
	}
	if rate := labWAN(t, ctx, "down"); rate < 1.0 || rate > 1.74 {
		t.Fatalf("校准后下行实测速率 %.3f", rate)
	}
	// 切换回原比例尚未重放时，读回应提示不符，不得显示已经同步。
	act("qos_set", "mode", "compat", "scale", "100")
	if check := inspect("missing_rule"); check.ReasonCode != "htb_down_rate_mismatch" || check.DownCalibratedKbps != 0 {
		t.Fatal("未识别旧内核速率", check)
	}
	if err := os.Remove(qosMarkerPath); err != nil {
		t.Fatal(err)
	}
	refreshDevices(live)
	act("rule_set", "rate_down", "2mbit", "rate_up", "1mbit")
	// 直接重放两次，覆盖 HTTP 互斥、持久化重建及跨栈重复提交。
	restore(1)
	restore(1)
	d := inspect("idle")
	if d.DownKernelCeilKbps != 2000 || d.UpKernelCeilKbps != 1000 || d.ReasonCode != "baseline" {
		t.Fatalf("wrong rate or baseline %+v", d)
	}
	beforeLAN := labLANClass(t, ctx)
	if rate := labTransfer(t, 'L', 768<<10); rate < 4 {
		t.Fatalf("LAN pass-through throttled %.3f", rate)
	}
	if line, err := lanPeer.ReadString('\n'); err != nil || strings.TrimSpace(line) != "LAN_CLOSED" {
		t.Fatalf("LAN peer did not confirm TCP close: %q err=%v", line, err)
	}
	afterLAN := labLANClass(t, ctx)
	if afterLAN < beforeLAN+768<<10 {
		t.Fatalf("LAN bypass counters before=%d after=%d", beforeLAN, afterLAN)
	}
	t.Logf("LAN direct 1:fffe bytes=%d", afterLAN-beforeLAN)
	down := labWAN(t, ctx, "down")
	up := labWAN(t, ctx, "up")
	if n := labLANClass(t, ctx); n != afterLAN {
		t.Fatalf("WAN entered LAN bypass: before=%d after=%d", afterLAN, n)
	}
	if down < 1.4 || down > 2.3 || up < .7 || up > 1.15 {
		t.Fatalf("rates outside delivered bounds %.3f/%.3f", down, up)
	}
	d = inspect("hit")
	if d.DownDeltaBytes < 768<<10 || d.UpDeltaBytes < 512<<10 {
		t.Fatal("incomplete counters", d)
	}
	// 此来宾没有常驻设备扫描器。每轮操作前写入本次已联通的设备清单。
	refreshDevices(live)
	act("delay_set", "delay_ms", "101", "jitter_ms", "0", "loss_pct", "0")
	inspect("idle")
	added := rtt() - base
	if added < 85*time.Millisecond || added > 145*time.Millisecond {
		t.Fatalf("target 101ms additional RTT, observed %v", added)
	}
	act("delay_set", "delay_ms", "120", "jitter_ms", "15", "loss_pct", "0")
	inspect("idle")
	if med := rtt() - base; med < 70*time.Millisecond || med > 180*time.Millisecond {
		t.Fatalf("jitter median %v", med)
	}
	// 脚本只在来宾 tmpfs 的副本上改动。锁回收后再读两侧真实内核队列及 UDP。
	func() {
		manager := filepath.Join(dir, "bin", "tc_manager.sh")
		orig, err := os.ReadFile(manager)
		if err != nil {
			t.Fatal(err)
		}
		needle := `echo "DELAY_APPLY_MODE=$DELAY_MODE"`
		if bytes.Count(orig, []byte(needle)) != 1 {
			t.Fatal("fault injection site changed")
		}
		injected := strings.Replace(string(orig), needle, `if [ "$loss" = 100 ]; then
     : > "$HNC_DIR/run/changed_both"
     sleep 180
 fi
 `+needle, 1)
		if err := os.WriteFile(manager, []byte(injected), 0755); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(manager, orig, 0755); err != nil {
				t.Fatal(err)
			}
		}()
		body, _ := json.Marshal(map[string]any{"action": "delay_set", "params": map[string]string{"mac": labMAC, "delay_ms": "0", "jitter_ms": "0", "loss_pct": "100"}})
		var res actionResp
		begin := time.Now()
		call("/api/action", body, &res, http.StatusInternalServerError)
		t.Logf("DELAY TIMEOUT elapsed=%s %+v", time.Since(begin), res)
		if _, err := os.Stat(filepath.Join(dir, "run", "changed_both")); err != nil {
			t.Fatal("fault not reached", err)
		}
		if res.OK || res.Status != actionStatusFailed || res.stepState("rollback") != actionStepCompensated || !strings.Contains(res.Detail, "timeout") {
			t.Fatalf("no proof of rollback %+v", res)
		}
		if _, err := os.Stat(filepath.Join(dir, "run", "tc_action.lock")); !os.IsNotExist(err) {
			t.Fatal("abandoned lock", err)
		}
		for _, queue := range []struct{ dev, handle string }{{"wlan2", "3005:"}, {"ifb0", "4005:"}} {
			dev := queue.dev
			b, err := exec.CommandContext(ctx, "tc", "qdisc", "show", "dev", dev).CombinedOutput()
			normalized := strings.Join(strings.Fields(string(b)), " ")
			t.Logf("ROLLED BACK %s %s", dev, normalized)
			if err != nil || !labDelayRestored(string(b), queue.handle) {
				t.Fatal("not restored", dev, err, normalized)
			}
		}
		if med := rtt() - base; med < 70*time.Millisecond || med > 180*time.Millisecond {
			t.Fatalf("rollback jitter median %v", med)
		}
	}()
	refreshDevices(live)
	act("delay_set", "delay_ms", "0", "jitter_ms", "0", "loss_pct", "100")
	inspect("idle")
	// 回显超时本身不能证明是目标队列丢弃。必须同时核对实际 netem 计数之差。
	dropsBefore := labLossDrops(t, ctx, "1:5")
	labWAN(t, ctx, "loss")
	dropsAfter := labLossDrops(t, ctx, "1:5")
	t.Logf("NETEM 100%% loss drops=%d -> %d", dropsBefore, dropsAfter)
	if dropsAfter < dropsBefore+9 {
		t.Fatal("目标队列未证实九次丢弃")
	}
	if r := act("rule_sqm", "enabled", "true"); r.Status != actionStatusPendingSync {
		t.Fatalf("SQM should wait: %+v", r)
	}
	act("delay_clear")
	checkSQM := func(phase string) {
		t.Helper()
		for _, dev := range []string{"wlan2", "ifb0"} {
			out, err := exec.CommandContext(ctx, "tc", "qdisc", "show", "dev", dev).CombinedOutput()
			t.Logf("SQM %s on %s: %s", phase, dev, out)
			found := false
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "parent 1:5 ") && (strings.HasPrefix(line, "qdisc fq_codel ") || phase == "delay_clear" && strings.HasPrefix(line, "qdisc cake ")) {
					found = true
				}
			}
			if err != nil || !found {
				t.Errorf("SQM not restored at %s on %s", phase, dev)
			}
		}
	}
	checkSQM("delay_clear")
	inspect("idle")
	if med := rtt() - base; med > 40*time.Millisecond {
		t.Fatalf("RTT did not recover: %v", med)
	}
	// 过期清单应在写入前明确拒绝，保留原双向限速。核验后再模拟扫描器发布新清单。
	aged := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(filepath.Join(dir, "data", "devices.json"), aged, aged); err != nil {
		t.Fatal(err)
	}
	oldBody, _ := json.Marshal(map[string]any{"action": "rule_clear", "params": map[string]string{"mac": labMAC}})
	var oldResp actionResp
	call("/api/action", oldBody, &oldResp, http.StatusConflict)
	t.Logf("STALE SNAPSHOT %+v", oldResp)
	if oldResp.OK || oldResp.Error != "conflict" || oldResp.Status != actionStatusFailed {
		t.Fatalf("过期清单结果错误 %+v", oldResp)
	}
	for _, side := range []struct {
		dev  string
		rate uint64
	}{{"wlan2", 250000}, {"ifb0", 125000}} {
		idx, e := nlIfaceIndexByName(side.dev)
		if e != nil {
			t.Fatal(e)
		}
		if e = nlVerifyDeviceClass(idx, 5, true, side.rate); e != nil {
			t.Fatalf("过期清单越过写入边界 %s %v", side.dev, e)
		}
	}
	refreshDevices(live)
	// 先测 CAKE，再用探测文件模拟只能选择 fq_codel 的内核。
	// 关闭普通叶子的默认 AQM，不应撤掉用户明确启用的 SQM。
	aqmPath := filepath.Join(dir, "run", "tc_leaf_aqm")
	was, readErr := os.ReadFile(aqmPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	writeFileT(t, aqmPath, "off\n")
	capsPath := filepath.Join(dir, "run", "qdisc_caps.json")
	prevCaps, capsErr := os.ReadFile(capsPath)
	if capsErr != nil && !os.IsNotExist(capsErr) {
		t.Fatal(capsErr)
	}
	writeFileT(t, capsPath, `{"chosen":"fq_codel","available":["fq_codel"]}`)
	if a := act("rule_sqm", "enabled", "true"); a.Status != actionStatusVerified || !strings.Contains(a.Detail, "qdisc=fq_codel uplink=fq_codel") {
		t.Fatal("缺少双向 fq_codel 回执", a)
	}
	checkSQM("explicit")
	act("rule_set", "rate_down", "2mbit", "rate_up", "0")
	checkSQM("down_only")
	act("rule_set", "rate_down", "2mbit", "rate_up", "1mbit")
	checkSQM("limit_restored")
	act("rule_clear")
	checkSQM("limit_cleared")
	if capsErr == nil {
		writeFileT(t, capsPath, string(prevCaps))
	} else if e := os.Remove(capsPath); e != nil {
		t.Fatal(e)
	}
	if readErr == nil {
		writeFileT(t, aqmPath, string(was))
	} else if err := os.Remove(aqmPath); err != nil {
		t.Fatal(err)
	}
	// SQM 仍占用设备类，限速已撤销。模拟一次先前中断留下的孤立上行限速。
	act("delay_set", "delay_ms", "40", "jitter_ms", "0", "loss_pct", "0")
	if raw, err := exec.CommandContext(ctx, "tc", "class", "change", "dev", "ifb0", "parent", "1:1", "classid", "1:5", "htb", "rate", "1mbit", "ceil", "1mbit").CombinedOutput(); err != nil {
		t.Fatalf("cannot inject stale IFB class %v: %s", err, raw)
	}
	if before := labWAN(t, ctx, "up"); before < .65 || before > 1.2 {
		t.Fatalf("injection did not limit upload: %.3f", before)
	}
	act("delay_clear")
	for _, p := range []struct {
		dev, dir string
		floor    float64
	}{{"ifb0", "up", 2}, {"wlan2", "down", 4}} {
		idx, err := nlIfaceIndexByName(p.dev)
		if err != nil {
			t.Fatal(err)
		}
		got, present, err := nlReadDeviceClassRate(idx, 5)
		after := labWAN(t, ctx, p.dir)
		t.Logf("SHARED RESET %s class=%d B/s present=%v TCP=%.3f Mbps", p.dev, got, present, after)
		if err != nil || !present || !limitRateMatch(got, DefaultHTBRootRateBps) || after < p.floor {
			t.Fatalf("stale %s rate after delay_clear %v", p.dev, err)
		}
	}
	refreshDevices(live)
	act("rule_set", "rate_down", "2mbit", "rate_up", "1mbit")
	act("rule_sqm", "enabled", "false")
	act("rule_clear")
	if after := labWAN(t, ctx, "down"); after < 4 {
		t.Fatalf("stale download rate %.3f", after)
	}
	if after := labWAN(t, ctx, "up"); after < 2 {
		t.Fatalf("stale upload rate %.3f", after)
	}
	var r DataplaneVerifyReport
	request("/api/dataplane_verify", nil, &r)
	if !r.OK || len(r.Devices) != 0 || r.Summary.OverallStatus != "ok" {
		t.Fatalf("still controlled: %+v", r)
	}
	refreshDevices(live)
	if a := act("bl_add"); a.Steps["v4_block"] != "verified" || a.Steps["v6_block"] != "verified" {
		t.Fatal("firewall did not verify both stacks", a)
	}
	forward(true)
	// 设备清单在来宾内受控更新。旧租约由另一 MAC 接手时，不得沿用旧的按地址封禁。
	refreshDevices(`{"02:5a:00:00:00:05":{"ip":"192.168.43.5","iface":"wlan2","online":false},"02:5a:00:00:00:06":{"ip":"192.168.43.5","iface":"wlan2","online":true}}`)
	restore(0)
	rows, e := exec.CommandContext(ctx, "iptables", "-t", "filter", "-S", "HNC_CTRL").CombinedOutput()
	if e != nil || bytes.Contains(rows, []byte("192.168.43.5")) || !strings.Contains(strings.ToLower(string(rows)), labMAC) {
		t.Fatalf("stale or missing MAC-only block: %s %v", rows, e)
	}
	refreshDevices(live)
	restore(0)
	forward(true)
	act("bl_del")
	forward(false)
	act("rule_set", "rate_down", "3mbit", "rate_up", "2mbit")
	// 用真实规则验证手动清理。此前该设备曾开关过弱网、SQM 与黑名单。
	// 先尝试清理在线机，再断开来宾专属 veth 对端。仅停止发流时对端
	// 仍会用 IPv6 链路本地地址重建邻居，此时 HNC 应当保护这台设备。
	checkOffline := func(wantOnline bool) {
		t.Helper()
		var page struct {
			Revision string           `json:"cleanup_revision"`
			Devices  []map[string]any `json:"devices"`
		}
		request("/api/devices", nil, &page)
		found := false
		for _, row := range page.Devices {
			if row["mac"] == labMAC && row["online"] == wantOnline && row["cleanup_has_entry"] == true {
				found = true
			}
		}
		if !found {
			t.Fatalf("清理前的设备证据不符 online=%t %+v", wantOnline, page.Devices)
		}
		a := act("cleanup_offline_confirmed", "targets", labMAC, "revision", page.Revision, "include_rules", "1")
		var d offlineCleanupResult
		if a.Status != "verified" || json.Unmarshal([]byte(a.Detail), &d) != nil || !d.OK {
			t.Fatal(a)
		}
		if wantOnline && (d.Online != 1 || d.RulesRemoved != 0 || d.Removed != 0) ||
			!wantOnline && (d.RulesRemoved != 1 || d.Removed != 1 || len(d.Hidden) != 1 || d.Hidden[0] != labMAC) {
			t.Fatal("任务范围不符", a)
		}
		raw, ok := readOfflineRules(dir)
		if !ok || (raw.keys[labMAC] != "") != wantOnline {
			t.Fatal("规则读回不符")
		}
		for _, dev := range []string{"wlan2", "ifb0"} {
			idx, err := nlIfaceIndexByName(dev)
			if err != nil {
				t.Fatal(err)
			}
			_, present, err := nlReadDeviceClassRate(idx, 5)
			if err != nil || present != wantOnline {
				t.Fatalf("清理后类核实 %s present=%t err=%v", dev, present, err)
			}
		}
	}
	refreshDevices(live)
	checkOffline(true)
	disconnect()
	checkOffline(false)
	if _, err := os.Lstat(filepath.Join(dir, "run", "tc_delay_5")); !os.IsNotExist(err) {
		t.Fatal("撤销后仍有弱网回执", err)
	}
	for _, cmd := range []string{"iptables", "ip6tables"} {
		lines, err := exec.CommandContext(ctx, cmd, "-t", "mangle", "-S", "HNC_MARK").CombinedOutput()
		if err != nil || bytes.Contains(bytes.ToLower(lines), []byte(labMAC)) || bytes.Contains(lines, []byte("0x850000/")) {
			t.Fatalf("遗留标记 %s %v", lines, err)
		}
	}
	t.Log("OFFLINE_CLEANUP_KERNEL_OK")
	// 重新连接、重建规则，再走原有的两次清理和外部归属检查。
	reconnect()
	act("rule_set", "rate_down", "3mbit", "rate_up", "2mbit")
	finishCleanup()
}
