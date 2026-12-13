//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const ctRow620 = "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.43.12 dst=203.0.113.88 sport=1000 dport=443 packets=1 bytes=1000 src=203.0.113.88 dst=10.0.0.1 sport=443 dport=1000 packets=2 bytes=5000 mark=0 use=1\n"

func TestCTIntegrity620Proc(t *testing.T) {
	const reply = "packets=2 bytes=5000"
	unreplied := strings.Replace(ctRow620, " src=203", " [UNREPLIED] src=203", 1)
	for _, tc := range []struct {
		name, row   string
		valid, acct bool
	}{
		{"正常", ctRow620, true, true},
		{"应答确实为零", strings.Replace(ctRow620, "bytes=5000", "bytes=0", 1), true, true},
		{"显式未回复", strings.Replace(unreplied, reply, "", 1), true, true},
		{"缺上行", strings.Replace(ctRow620, "bytes=1000", "", 1), true, false},
		{"缺下行", strings.Replace(ctRow620, reply, "", 1), true, false},
		{"上行溢出", strings.Replace(ctRow620, "bytes=1000", "bytes=18446744073709551616", 1), true, false},
		{"下行坏值", strings.Replace(ctRow620, "bytes=5000", "bytes=bad", 1), true, false},
		{"重复下行", strings.Replace(ctRow620, reply, reply+" bytes=5", 1), true, false},
		{"未回复但下行半条", strings.Replace(unreplied, reply, "packets=1", 1), true, false},
		{"未回复但计数截断", strings.Replace(unreplied, reply, "bytes", 1), true, false},
		{"应答元组截断", strings.Split(unreplied, " src=203")[0], false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := parseConntrackLine(tc.row)
			if ok != tc.valid || e.Acct != tc.acct || tc.acct && e.UpB != 1000 || !tc.acct && e.UpB|e.DnB != 0 {
				t.Fatalf("ok=%v, acct=%v, up=%d, down=%d", ok, e.Acct, e.UpB, e.DnB)
			}
		})
	}
}

const ctNewType620 = nfnlSubsysCtnetlink<<8 | ipctnlMsgCtNew

func ctTuple620(attrs ...[]byte) []byte {
	body := synthDestroy("192.168.43.12", "203.0.113.88", 6, 1000, 443, 0, 0, false)
	for _, a := range attrs {
		body = append(body, a...)
	}
	return body
}

func TestCTIntegrity620NetlinkCounters(t *testing.T) {
	up := nest(ctaCountersOrig, nla(ctaCountersBytes, be64(1000)))
	down := nest(ctaCountersReply, nla(ctaCountersBytes, be64(5000)))
	replied := nla(ctnlAttrStatus, []byte{0, 0, 0, ctnlIPSSeenReply})
	noReply := nla(ctnlAttrStatus, []byte{0, 0, 0, 0})
	for _, tc := range []struct {
		name string
		body []byte
		acct bool
	}{
		{"正常", ctTuple620(up, down), true},
		{"显式未回复", ctTuple620(noReply, up), true},
		{"无状态缺下行", ctTuple620(up), false},
		{"有回复缺下行", ctTuple620(replied, up), false},
		{"缺上行", ctTuple620(down), false},
		{"下行半条", ctTuple620(noReply, up, nest(ctaCountersReply, nla(ctnlCountersPackets, be64(0)))), false},
		{"下行损坏", ctTuple620(noReply, up, nest(ctaCountersReply, nla(ctaCountersBytes, be16(1)))), false},
		{"重复上行", ctTuple620(up, up, down), false},
		{"无计数", ctTuple620(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := parseCtNetlinkEntry(ctNewType620, tc.body, nil)
			if !ok || e.Acct != tc.acct || tc.acct && e.UpB != 1000 || !tc.acct && e.UpB|e.DnB != 0 {
				t.Errorf("连接计数错误 %+v", e)
			}
			ev, ok := parseCtDestroy(ctDeleteType, tc.body, time.Now())
			if !ok || ev.HasCnt != tc.acct || tc.acct && ev.UpB != 1000 || !tc.acct && ev.UpB|ev.DnB != 0 {
				t.Errorf("销毁事件计数错误 %+v", ev)
			}
			start, ok := parseCtNew(ctNewType620, tc.body, time.Now())
			if !ok || start.Key != e.key() {
				t.Error("无计数也应保留完整的建连元组")
			}
		})
	}
}

func TestCTIntegrity620Dump(t *testing.T) {
	frame := func(kind, flags uint16, body []byte) []byte {
		return wrapTestNLMsg(kind, flags, 1, body)
	}
	var errno [4]byte
	n := -int32(syscall.ENOBUFS)
	binary.NativeEndian.PutUint32(errno[:], uint32(n))
	done := frame(syscall.NLMSG_DONE, 0, nil)
	entry := frame(ctNewType620, 0, ctTuple620())
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{"中断", frame(syscall.NLMSG_DONE, 0x10, nil)},
		{"中断分片", frame(ctNewType620, 0x10, ctTuple620())},
		{"丢包", frame(syscall.NLMSG_OVERRUN, 0, nil)},
		{"结束码错误", frame(syscall.NLMSG_DONE, 0, errno[:])},
		{"短结束码", frame(syscall.NLMSG_DONE, 0, []byte{1})},
		{"短帧头", entry[:5]},
		{"尾部缺失", append(entry, 1, 2, 3)},
		{"截断属性", frame(ctNewType620, 0, append(ctTuple620(), 22, 0, 1, 0))},
		{"无元组", frame(ctNewType620, 0, []byte{2, 0, 0, 0})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, ended, err := parseCtNetlinkDumpChunk(tc.frame, "", nil, nil); err == nil || ended {
				t.Errorf("缺页误判为有效消息 done=%v err=%v", ended, err)
			}
		})
	}
	ack := frame(syscall.NLMSG_ERROR, 0, make([]byte, 4))
	if _, _, _, ended, err := parseCtNetlinkDumpChunk(ack, "", nil, nil); err != nil || ended {
		t.Errorf("ACK 不是结束帧 done=%v err=%v", ended, err)
	}
	if _, _, _, ended, err := parseCtNetlinkDumpChunk(done, "", nil, nil); err != nil || !ended {
		t.Errorf("旧内核空结束帧应成功 done=%v err=%v", ended, err)
	}
	if _, _, _, _, err := parseCtNetlinkDumpChunk(entry, "", nil, make([]ctEntry, ctMaxLines)); !errors.Is(err, syscall.EOVERFLOW) {
		t.Errorf("超量未标记 EOVERFLOW: %v", err)
	}
}

func TestCTIntegrity620Snapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ct")
	t.Setenv("HNC_CONNTRACK_PATH", path)
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
	ctState.mu.Lock()
	snap, prev, tried := ctState.snap, ctState.prev, ctState.acctTried
	ctState.snap, ctState.prev, ctState.acctTried = nil, nil, true
	ctState.mu.Unlock()
	t.Cleanup(func() {
		ctState.mu.Lock()
		ctState.snap, ctState.prev, ctState.acctTried = snap, prev, tried
		ctState.mu.Unlock()
	})
	read := func(data string) *ctSnapshot {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		ctState.mu.Lock()
		if ctState.snap != nil {
			at := time.Now().Add(-2 * time.Second)
			ctState.snap.at = at
			for k, p := range ctState.prev {
				p.at = at
				ctState.prev[k] = p
			}
		}
		ctState.mu.Unlock()
		return conntrackSnapshot()
	}
	read(ctRow620)
	half := strings.Replace(ctRow620, "bytes=5000", "", 1)
	if s := read(half); s.acct || len(s.upBps)+len(s.dnBps) != 0 {
		t.Error("半条计数仍参与差分")
	}
	if s := read(ctRow620); len(s.upBps)+len(s.dnBps) != 0 {
		t.Errorf("计数恢复首帧重计了历史字节 %+v", s.dnBps)
	}
	if s := read(strings.Replace(ctRow620, "bytes=5000", "bytes=5100", 1)); len(s.dnBps) != 1 {
		t.Error("恢复后下一帧没有速率")
	}
	if s := read(ctRow620 + "ipv4 2 tcp 6 300 ESTABLISHED src=192"); !s.partial || s.err == "" || !s.readable || len(s.entries) != 1 {
		t.Errorf("截断行无错误或未保留前缀 %+v", s)
	}
	if s := read("ipv4 2 tcp"); s.readable || s.err == "" {
		t.Error("残缺的连接表被当成完整空表")
	}
	if s := read(""); !s.readable || s.partial || s.err != "" {
		t.Error("真正空表应可用")
	}
}

func TestCTIntegrity620Seq(t *testing.T) {
	other := wrapTestNLMsg(syscall.NLMSG_DONE, 0, 8, nil)
	row := wrapTestNLMsg(ctNewType620, 0, 9, ctTuple620())
	stream := append(other, row...)
	stream = append(stream, wrapTestNLMsg(syscall.NLMSG_DONE, 0, 9, nil)...)
	if rows, _, _, done, err := parseCtNetlinkDumpSeq(stream, 9, "", nil, nil); err != nil || !done || len(rows) != 1 {
		t.Errorf("误收其它请求的结束帧 rows=%d done=%v err=%v", len(rows), done, err)
	}
	partial := append(row, wrapTestNLMsg(syscall.NLMSG_OVERRUN, 0, 9, nil)...)
	if rows, _, _, done, err := parseCtNetlinkDumpSeq(partial, 9, "", nil, nil); !errors.Is(err, syscall.ENOBUFS) || done || len(rows) != 1 {
		t.Errorf("丢包后应保留前缀 rows=%d done=%v err=%v", len(rows), done, err)
	}
}

// 只喂合成结果，覆盖单族内核与双栈读取中断。不得打开宿主机 socket。
func TestCTIntegrity620Families(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		err4, err6           error
		row4, row6, combined bool
		wantErr              error
	}{
		{"双栈正常", nil, nil, true, true, false, nil},
		{"一轮返回双栈", nil, nil, true, true, true, nil},
		{"一次返回双栈后中断", syscall.EIO, nil, true, true, true, syscall.EIO},
		{"单栈IPv4", nil, syscall.EAFNOSUPPORT, true, false, false, nil},
		{"单栈IPv6", syscall.EPROTONOSUPPORT, nil, false, true, false, nil},
		{"两族均不支持", syscall.EAFNOSUPPORT, syscall.EAFNOSUPPORT, false, false, false, syscall.EAFNOSUPPORT},
		{"已读IPv6后报不支持", nil, syscall.EAFNOSUPPORT, true, true, false, syscall.EAFNOSUPPORT},
		{"IPv6超时", nil, syscall.EAGAIN, true, false, false, syscall.EAGAIN},
		{"IPv4中断", syscall.EIO, nil, false, true, false, syscall.EIO},
		{"未收到IPv6且IPv4空", nil, syscall.ENOBUFS, false, false, false, syscall.ENOBUFS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotErr error
			calls := 0
			dump := func() ([]ctEntry, bool, error) {
				var d ctNetlinkDump
				gotErr = d.collect(func(family uint8, seq uint32, wantFamily string) (bool, error) {
					calls++
					if family == syscall.AF_INET {
						if tc.row4 {
							d.entries = append(d.entries, ctEntry{Family: "ipv4"})
						}
						if tc.combined {
							d.entries = append(d.entries, ctEntry{Family: "ipv6"})
						}
						return tc.combined, tc.err4
					}
					if family != syscall.AF_INET6 || seq != 2 || wantFamily != "ipv6" {
						t.Fatal("补查地址族错误")
					}
					if tc.row6 {
						d.entries = append(d.entries, ctEntry{Family: "ipv6"})
					}
					return tc.row6, tc.err6
				})
				return d.entries, false, gotErr
			}
			var sn ctSnapshot
			sn.readNetlinkFallback(syscall.EACCES, dump)
			if !errors.Is(gotErr, tc.wantErr) || sn.partial != (tc.wantErr != nil) || (tc.wantErr != nil && !strings.Contains(sn.err, tc.wantErr.Error())) || (tc.wantErr == nil && sn.err != "") {
				t.Fatalf("部分结果与真实错误不匹配 err=%v snapshot=%+v", gotErr, sn)
			}
			wantRows := 0
			if tc.row4 {
				wantRows++
			}
			if tc.row6 {
				wantRows++
			}
			if tc.combined != (calls == 1) || len(sn.entries) != wantRows {
				t.Errorf("地址族重复读取或丢失前缀 calls=%d rows=%d", calls, len(sn.entries))
			}
		})
	}
}

// 真实文件路径同时出现计数缺失与新流时，不能重复结算有值的一侧，也不能漏掉另一条流。
func TestCTIntegrity620Usage(t *testing.T) {
	dir, s, now, _ := usageSessionFixture(t)
	half := strings.Replace(usageCT620(usageTarget, 1000, 1030), "bytes=0", "", 1)
	local := usageCT620("192.168.100.12", 1001, 13)
	if got := usageFeed620(t, dir, s, now.Add(10*time.Second), half+local); got != 13 {
		t.Fatalf("仅新连接应结算 13，实际 %d", got)
	}
	if got := usageFeed620(t, dir, s, now.Add(20*time.Second), usageCT620(usageTarget, 1000, 1050)+local); got != 50 {
		t.Fatalf("旧连接恢复后应只计 50，实际 %d", got)
	}
}
