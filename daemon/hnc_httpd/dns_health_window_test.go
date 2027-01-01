package main

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 只监听回环空闲端口。自检和客户端请求都走实际 UDP 转发路径。
func dnsLoopbackResponder(t *testing.T, respond func([]byte, dnsQuery) []byte) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q, err := dnsParseQuery(buf[:n])
			if err == nil {
				_, _ = conn.WriteToUDP(respond(buf[:n], q), addr)
			}
		}
	}()
	t.Cleanup(func() { conn.Close(); <-done })
	return conn.LocalAddr().String()
}

func dnsHealthResponse(b []byte, q dnsQuery) []byte {
	if strings.HasSuffix(q.QName, ".invalid") {
		return dnsRcodeReply(b, q, dnsRcodeNXDomain)
	}
	if q.QName == "ok.example" {
		return buildTestAReply(b, q, net.IPv4(192, 0, 2, 11), 60, true)
	}
	if q.QName == "refused.example" {
		return dnsRcodeReply(b, q, dnsRcodeRefused)
	}
	return dnsRcodeReply(b, q, dnsRcodeServFail)
}

func dnsHealthHarness(t *testing.T, respond func([]byte, dnsQuery) []byte) *tkHarness {
	t.Helper()
	addr := dnsLoopbackResponder(t, respond)
	h := newTKHarness(t)
	h.tk.probe = dnsProbe
	if r := actionDNSTakeoverSet(h.s, map[string]string{"enabled": "true", "upstream": addr}); !r.OK || r.Status != actionStatusVerified {
		t.Fatal(r)
	}
	return h
}

func dnsHealthQueries(t *testing.T, h *tkHarness, name string, count, rc int) {
	t.Helper()
	for i := 0; i < count; i++ {
		q := dnsBuildQuery(uint16(i), name, dnsTypeA, 0, false)
		if got := mustResp(t, h.tk.fwd.handle(q, dnsTestClient, "udp")).Rcode; got != rc {
			t.Fatalf("%s 应答码=%d，期望=%d", name, got, rc)
		}
	}
}

func TestDNSClientHealthSparseFailure(t *testing.T) {
	for _, ticks := range []int{1, 2} {
		t.Run(strconv.Itoa(ticks*10)+"s", func(t *testing.T) {
			h := dnsHealthHarness(t, dnsHealthResponse)
			dnsTickAfter(h, 10*time.Second)
			for i := 1; i <= 10; i++ {
				dnsHealthQueries(t, h, "down.example", 1, dnsRcodeServFail)
				for j := 0; j < ticks; j++ {
					dnsTickAfter(h, 10*time.Second)
				}
				if i < 10 && !h.tk.active {
					t.Fatalf("第 %d 次失败提前回退", i)
				}
			}
			m := dnsSnapshot620(t, h)
			st := m["stats"].(map[string]any)
			if m["state"] != "failopen" || m["last_error"] != "upstream_errors" || m["healthy"] != false || st["queries"] != float64(10) ||
				st["errors"] != float64(10) || st["servfail"] != float64(10) || st["upstream"] != float64(10) || st["upstream_errs"] != float64(10) ||
				st["selftests"] != float64(2+9*ticks+1) || st["selftest_errs"] != float64(0) ||
				st["upstream_success_rate"] != float64(0) || st["selftest_success_rate"] != float64(1) {
				t.Fatalf("自检与客户端异常统计或回退错误 %v", m)
			}
		})
	}
}

func TestDNSClientHealthFirstWindowAndSwitch(t *testing.T) {
	for _, mode := range []string{"cold", "same", "different", "route_lost"} {
		t.Run(mode, func(t *testing.T) {
			h := dnsHealthHarness(t, dnsHealthResponse)
			if mode != "cold" {
				dnsTickAfter(h, 10*time.Second)
			}
			dnsHealthQueries(t, h, "down.example", 19, dnsRcodeServFail)
			switch mode {
			case "same", "different":
				h.set(func() { h.netSig = "192.0.2.78|new-uplink" })
				if mode == "different" {
					up := dnsLoopbackResponder(t, dnsHealthResponse)
					h.conf(`{"enabled":true,"upstream":"` + up + `"}`)
				}
			case "route_lost":
				h.set(func() { h.netSig = "" })
			}
			dnsTickAfter(h, 10*time.Second)
			m := dnsSnapshot620(t, h)
			switched := mode == "same" || mode == "different"
			if m["healthy"] != switched || (!switched && m["last_error"] != "upstream_errors") || m["stats"].(map[string]any)["errors"] != float64(19) {
				t.Fatalf("首轮或切网后错误窗口不正确 %v", m)
			}
			if switched {
				dnsHealthQueries(t, h, "down.example", 20, dnsRcodeServFail)
				dnsTickAfter(h, 10*time.Second)
				if h.tk.active || h.tk.foReason != "upstream_errors" {
					t.Fatal("新网络首轮故障漏计")
				}
			}
		})
	}
}

func TestDNSClientHealthMixedWindow(t *testing.T) {
	h := dnsHealthHarness(t, dnsHealthResponse)
	dnsHealthQueries(t, h, "refused.example", 9, dnsRcodeRefused)
	dnsHealthQueries(t, h, "resolved.invalid", 10, dnsRcodeNXDomain)
	dnsTickAfter(h, 10*time.Second)
	if !h.tk.active {
		t.Fatal("未满 20 次且未连续失败 10 次")
	}
	dnsHealthQueries(t, h, "down.example", 1, dnsRcodeServFail)
	dnsTickAfter(h, 10*time.Second)
	st := h.tk.fwd.Stats()
	if h.tk.active || h.tk.foReason != "upstream_errors" || st.Upstream != 20 || st.UpstreamErrs != 10 || st.ServFail != 1 || st.Errors != 1 {
		t.Fatalf("错误率边界或客户端实际 SERVFAIL 统计不符 %+v state=%s", st, h.tk.state)
	}
	dnsTickAfter(h, time.Minute)
	dnsTickAfter(h, 10*time.Second)
	if !h.tk.active {
		t.Fatal("重新挂接后沿用上次窗口")
	}
}

func TestDNSClientHealthLateResponse(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	h := dnsHealthHarness(t, func(b []byte, q dnsQuery) []byte {
		if q.QName == "late.example" {
			close(started)
			<-resume
		}
		return dnsHealthResponse(b, q)
	})
	reply := make(chan []byte, 1)
	go func() {
		reply <- h.tk.fwd.handle(dnsBuildQuery(1, "late.example", dnsTypeA, 0, false), dnsTestClient, "udp")
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(resume)
		t.Fatal("请求未进入上游")
	}
	h.set(func() { h.netSig = "192.0.2.78|new-uplink" })
	h.tk.fwd.SyncNetSig(h.netSig)
	close(resume)
	if got := mustResp(t, <-reply); got.Rcode != dnsRcodeServFail {
		t.Fatalf("旧请求应答错误 %v", got)
	}
	dnsHealthQueries(t, h, "down.example", 9, dnsRcodeServFail)
	dnsTickAfter(h, 10*time.Second)
	if !h.tk.active {
		t.Fatal("误把上一代迟到的失败计入新网络")
	}
	dnsHealthQueries(t, h, "down.example", 1, dnsRcodeServFail)
	dnsTickAfter(h, 10*time.Second)
	if h.tk.active || h.tk.foReason != "upstream_errors" {
		t.Fatal("漏计切网后、首次对账前的新交换")
	}
}

func TestDNSExchangeAccounting(t *testing.T) {
	h := dnsHealthHarness(t, dnsHealthResponse)
	initial := dnsSnapshot620(t, h)["stats"].(map[string]any)
	if initial["upstream_success_rate"] != nil || initial["upstream"] != float64(0) || initial["selftests"] != float64(1) {
		t.Fatalf("没有客户端请求时不能推算成功率 %v", initial)
	}
	dnsHealthQueries(t, h, "ok.example", 2, dnsRcodeNoError)
	f := h.tk.fwd
	q := dnsBuildQuery(7, "stale.example", dnsTypeA, 0, false)
	pq, _ := dnsParseQuery(q)
	r := buildTestAReply(q, pq, net.IPv4(192, 0, 2, 12), 1, true)
	f.cache.put(dnsCacheKey(pq), r, mustResp(t, r), time.Now().Add(-2*time.Second))
	dnsHealthQueries(t, h, "stale.example", 1, dnsRcodeNoError)
	st := f.Stats()
	if st.Queries != 3 || st.Cached != 1 || st.Stale != 1 || st.Errors != 0 || st.ServFail != 1 || st.Upstream != 2 || st.UpstreamErrs != 1 {
		t.Fatalf("命中或保活成功时的上游和客户统计错误 %+v", st)
	}
	if m := mustResp(t, f.handle(dnsBuildQuery(2, "down.example", dnsTypeA, 0, false), net.ParseIP("127.0.0.1"), "udp")); m.Rcode != dnsRcodeServFail {
		t.Fatal(m.Rcode)
	}
	api := dnsSnapshot620(t, h)["stats"].(map[string]any)
	if api["upstream_success_rate"] != 0.5 || api["selftest_success_rate"] != 0.5 || api["selftest_errs"] != float64(1) || api["errors"] != float64(0) || api["servfail"] != float64(1) {
		t.Fatalf("失败的本机自检污染客户端统计 %v", api)
	}
}

// 保活先回给客户端。上游仍在处理时不能先增加成功分母，后台结束后只记一次。
func TestDNSExchangeBackgroundCompletion(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		t.Run("cancel="+strconv.FormatBool(cancel), func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			up := dnsLoopbackResponder(t, func(b []byte, q dnsQuery) []byte {
				close(started)
				<-release
				return dnsRcodeReply(b, q, dnsRcodeServFail)
			})
			f := newDNSForwarder()
			f.SetUpstream(up)
			f.staleWait = 20 * time.Millisecond
			f.timeout = time.Second
			t.Cleanup(f.Close)
			q := dnsBuildQuery(11, "stale.example", dnsTypeA, 0, false)
			parsed, _ := dnsParseQuery(q)
			raw := buildTestAReply(q, parsed, net.IPv4(192, 0, 2, 11), 1, false)
			f.cache.put(dnsCacheKey(parsed), raw, mustResp(t, raw), time.Now().Add(-2*time.Second))
			out := f.handle(q, dnsTestClient, "udp")
			select {
			case <-started:
			case <-time.After(time.Second):
				close(release)
				t.Fatal("未发出刷新请求")
			}
			before := f.Stats()
			if cancel {
				f.Close()
			}
			close(release)
			f.wg.Wait()
			after := f.Stats()
			want := int64(1)
			if cancel {
				want = 0
			}
			if m := mustResp(t, out); m.Rcode != dnsRcodeNoError || m.MinTTL != dnsStaleReplyTTL || before.Upstream != 0 ||
				after.Stale != 1 || after.Upstream != want || after.UpstreamErrs != want || after.ServFail != want || after.Errors != 0 {
				t.Fatalf("前台应答或后台完成统计异常 before=%+v after=%+v", before, after)
			}
		})
	}
}

func TestDNSHealthRequiresAnswer(t *testing.T) {
	for _, kind := range []string{"查询回显", "应答残缺", "正常否定"} {
		t.Run(kind, func(t *testing.T) {
			up := dnsLoopbackResponder(t, func(b []byte, q dnsQuery) []byte {
				switch kind {
				case "查询回显":
					return b
				case "应答残缺":
					return dnsReplyHeader(b, q, dnsRcodeNoError, 1)
				default:
					return dnsRcodeReply(b, q, dnsRcodeNXDomain)
				}
			})
			f := newDNSForwarder()
			t.Cleanup(f.Close)
			f.SetUpstream(up)
			_, rc, err := dnsProbe(up, time.Second)
			q := dnsBuildQuery(57, "query.test", dnsTypeA, 0, false)
			got := mustResp(t, f.handle(q, dnsTestClient, "udp"))
			st := f.Stats()
			if kind == "正常否定" {
				if err != nil || rc != dnsRcodeNXDomain || got.Rcode != rc || st.UpstreamErrs != 0 || st.Errors != 0 {
					t.Fatalf("正常否定被当作故障 rc=%d err=%v %+v", rc, err, st)
				}
				return
			}
			if err == nil || got.Rcode != dnsRcodeServFail || st.Upstream != 1 || st.UpstreamErrs != 1 || st.Errors != 1 {
				t.Errorf("上游未给出有效应答，探测错误=%v 客户端应答码=%d 上游错误=%d 终端失败=%d", err, got.Rcode, st.UpstreamErrs, st.Errors)
			}
		})
	}
}
