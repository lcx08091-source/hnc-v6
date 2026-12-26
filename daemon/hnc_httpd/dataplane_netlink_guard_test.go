//go:build linux || android

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDumpRefusesPartialReadback(t *testing.T) {
	frame := func(kind, flags uint16, n int, code int32) []byte {
		b := make([]byte, rtnlMsgHdrLen+n)
		binary.LittleEndian.PutUint32(b, uint32(len(b)))
		binary.LittleEndian.PutUint16(b[4:], kind)
		binary.LittleEndian.PutUint16(b[6:], flags)
		binary.LittleEndian.PutUint32(b[8:], 37)
		if n >= 4 {
			binary.LittleEndian.PutUint32(b[16:], uint32(code))
		}
		return b
	}
	stale := frame(rtnlMsgDone, 0x10, 4, -22)
	binary.LittleEndian.PutUint32(stale[8:], 36)
	for _, tc := range []struct {
		name      string
		msg       []byte
		done, bad bool
	}{
		{"正常结束", frame(rtnlMsgDone, 0, 4, 0), true, false},
		{"旧内核空结束帧", frame(rtnlMsgDone, 0, 0, 0), true, false},
		{"忽略上次序列号", append(stale, frame(rtnlMsgDone, 0, 4, 0)...), true, false},
		{"内核中断", frame(rtnlMsgDone, 0x10, 4, 0), false, true},
		{"数据中断", append(frame(rtnlMsgNoop, 0x10, 0, 0), frame(rtnlMsgDone, 0, 0, 0)...), false, true},
		{"结束帧携带EINVAL", frame(rtnlMsgDone, 0, 4, -22), false, true},
		{"结束帧被截断", frame(rtnlMsgDone, 0, 2, 0), false, true},
		{"拒绝访问", frame(rtnlMsgError, 0, 4, -1), false, true},
		{"只有ACK", frame(rtnlMsgError, 0, 4, 0), false, false},
		{"队列溢出", frame(4, 0, 0, 0), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done, err := parseTCClassDumpChunkWithSeq(tc.msg, 37, 11, map[string]HTBClassStat{})
			if done != tc.done || (err != nil) != tc.bad {
				t.Errorf("class: done=%v err=%v", done, err)
			}
			done, err = parseQdiscBriefChunkWithSeq(tc.msg, 37, 11, &[]rtnlQdiscBrief{})
			if done != tc.done || (err != nil) != tc.bad {
				t.Errorf("qdisc: done=%v err=%v", done, err)
			}
			done, bad := parseIngressFilterSummaryChunkWithSeq(tc.msg, 37, 11, &[]string{})
			if done != tc.done || bad != tc.bad {
				t.Errorf("filter: done=%v bad=%v", done, bad)
			}
		})
	}
}

func TestIngressPoliceAttrsMatchKernelUAPI(t *testing.T) {
	// linux/pkt_cls.h 的 TCA_U32_POLICE=6，2 是 TCA_U32_HASH。fw 的 TCA_FW_POLICE=2。
	for _, tc := range []struct {
		kind  string
		attr  uint16
		found bool
	}{
		{"u32", 6, true}, {"fw", 2, true}, {"u32", 2, false}, {"fw", 6, false},
	} {
		opts := rtnlPutAttr(nil, tc.attr, rtnlPutAttr(nil, 1, make([]byte, 56)))
		attrs := rtnlPutAttr(rtnlPutAttrString(nil, rtnlTcaKind, tc.kind), rtnlTcaOptions, opts)
		msg := rtnlBuildTCMsg(rtnlNewTFilter, rtnlFMulti, 1, 11, 0x80000001, 0xfffffff2, uint32(309)<<16|uint32(rtnlHtons(rtnlEthPIP)), attrs)
		var lines []string
		_, bad := parseIngressFilterSummaryChunkWithSeq(msg, 1, 11, &lines)
		summary := strings.Join(lines, "\n")
		if bad || devicePolicePresent(summary, 9) != tc.found || devicePolicePresent(summary, 8) || !strings.Contains(summary, "protocol ip ") {
			t.Errorf("kind=%s attr=%d bad=%v summary=%s", tc.kind, tc.attr, bad, summary)
		}
	}
}

func TestNativeTCDeleteErrorsPreserveDetails(t *testing.T) {
	for _, tc := range []struct {
		msg    string
		absent bool
	}{
		{"RTNETLINK answers: No such file or directory", true},
		{"RTNETLINK answers: Operation not permitted", false},
		{"RTNETLINK answers: Invalid argument", false},
		{"Cannot find device wlan2", false},
		{"tc: unknown option or command not found", false},
	} {
		bin := filepath.Join(t.TempDir(), "tc")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho '"+tc.msg+"' >&2\nexit 2\n"), 0755); err != nil {
			t.Fatal(err)
		}
		err := defaultRunNativeTC(bin, "filter", "del")
		if err == nil || !strings.Contains(err.Error(), tc.msg) || nativeTCAbsentErr(err) != tc.absent {
			t.Errorf("msg=%q err=%v", tc.msg, err)
		}
	}
	missing := defaultRunNativeTC(filepath.Join(t.TempDir(), "missing"), "filter", "del")
	if missing == nil || nativeTCAbsentErr(missing) {
		t.Errorf("找不到 tc 本身不能当作过滤器已不存在: %v", missing)
	}
}

func TestIngressRequiresVerifiedTargetAndBPFName(t *testing.T) {
	oldResolve := nlResolveIfaceIndexFn
	t.Cleanup(func() { nlResolveIfaceIndexFn = oldResolve })
	nlResolveIfaceIndexFn = func(name string) (int, error) {
		if name != "ifb0" {
			t.Fatal(name)
		}
		return 25, nil
	}
	for _, tc := range []struct {
		kind       string
		actionAttr uint16
		ifidx      uint32
		eaction    uint32
		valid      bool
	}{
		{"matchall", 2, 25, 1, true}, {"u32", 7, 25, 1, true}, {"matchall", 2, 25, 2, false},
		{"matchall", 2, 12, 1, false}, {"matchall", 5, 25, 1, false},
	} {
		mirred := make([]byte, 28)
		binary.LittleEndian.PutUint32(mirred[8:], 4)
		binary.LittleEndian.PutUint32(mirred[20:], tc.eaction)
		binary.LittleEndian.PutUint32(mirred[24:], tc.ifidx)
		act := rtnlPutAttrString(nil, 1, "mirred")
		act = rtnlPutAttr(act, 2|0x8000, rtnlPutAttr(nil, 2, mirred))
		opts := rtnlPutAttr(nil, tc.actionAttr|0x8000, rtnlPutAttr(nil, 1, act))
		line := limitSummaryOf(t, tc.kind, 2, opts)
		if strings.Contains(line, "Redirect to device ifb0") != tc.valid {
			t.Errorf("条件 %+v，输出 %q", tc, line)
		}
	}
	for _, tc := range []struct {
		name  string
		flags uint32
		valid bool
	}{
		{"hnc_clsact", 1, true}, {"hnc_clsact_eg", 1, false}, {"hnc_clsact_old", 1, false}, {"hnc_clsact", 0, false}, {"ifb0_mirred_police", 1, false},
	} {
		opts := rtnlPutAttrString(nil, 7, tc.name)
		opts = rtnlPutAttrU32(opts, 8, tc.flags)
		line := limitSummaryOf(t, "bpf", 1, opts)
		if strings.Contains(line, "hnc_clsact direct-action") != tc.valid || strings.Contains(line, "ifb0") || strings.Contains(line, "police") {
			t.Errorf("条件 %+v，输出 %q", tc, line)
		}
	}
}
func limitSummaryOf(t *testing.T, kind string, prio int, opts []byte) string {
	t.Helper()
	attrs := rtnlPutAttr(rtnlPutAttrString(nil, rtnlTcaKind, kind), rtnlTcaOptions, opts)
	msg := rtnlBuildTCMsg(rtnlNewTFilter, rtnlFMulti, 1, 11, 1, 0xfffffff2, uint32(prio)<<16|uint32(rtnlHtons(rtnlEthPAll)), attrs)
	var lines []string
	if _, bad := parseIngressFilterSummaryChunkWithSeq(msg, 1, 11, &lines); bad || len(lines) != 1 {
		t.Fatalf("解析失败: %v", lines)
	}
	return lines[0]
}

func FuzzLimitNetlinkReadback(f *testing.F) {
	for _, v := range [][]byte{
		nil, buildTestNLMsgDone(1),
		buildHTBClassUpsertMsg(1, 11, rtnlHtbRootMaj, rtnlHtbRootCls, 250000, 250000, 65536, 65536, 1000, 0, pschedDefaultTickUsec),
		rtnlBuildTCMsg(rtnlNewTFilter, rtnlFMulti, 1, 11, 1, 0xfffffff2, 2<<16, rtnlPutAttr(rtnlPutAttrString(nil, rtnlTcaKind, "u32"), rtnlTcaOptions, []byte{1, 2, 3, 4})),
	} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		_, _ = parseTCClassDumpChunkWithSeq(b, 0, 11, map[string]HTBClassStat{})
		_, _ = parseQdiscBriefChunkWithSeq(b, 0, 11, &[]rtnlQdiscBrief{})
		_, _ = parseIngressFilterSummaryChunkWithSeq(b, 0, 11, &[]string{})
	})
}

func parseIngressFilterSummaryChunkWithSeq(b []byte, wantSeq uint32, wantIfIndex int, lines *[]string) (bool, bool) {
	var filters []tcIngressFilter
	done, err := parseIngressFilterChunk(b, wantSeq, wantIfIndex, &filters)
	if err != nil {
		return false, true
	}
	summarizeIngressFilters(filters, lines)
	return done, false
}

func TestIngressValidatesRateAndAddress(t *testing.T) {
	// 由已知的 IPv4 u32 分类消息抽取协议层选择器，另行注入两种 police ABI。
	msg, err := buildU32IPv4FilterMsg(1, 11, 0x10000, 305, []byte{192, 168, 43, 8}, true, 0x10005)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := readTCFilterAttrs(msg[36:])
	addr, _ := readTCFilterAttrs(raw[rtnlTcaOptions])
	sel := addr[rtnlTcaU32Sel]
	if got := ingressSource(sel, rtnlEthPIP); got != "192.168.43.8" {
		t.Fatalf("IPv4: %s", got)
	}
	if got := ingressSource(sel[:len(sel)-1], rtnlEthPIP); got != "" {
		t.Fatalf("truncated: %s", got)
	}
	for _, legacy := range []bool{true, false} {
		tbf := make([]byte, 56)
		binary.LittleEndian.PutUint32(tbf, 0x17)
		binary.LittleEndian.PutUint32(tbf[4:], 2)
		binary.LittleEndian.PutUint32(tbf[28:], 250000)
		parms := rtnlPutAttr(nil, 1, tbf)
		opts := rtnlPutAttr(nil, rtnlTcaU32Sel, sel)
		want := uint64(250000)
		if legacy {
			opts = rtnlPutAttr(opts, 6, parms)
		} else {
			want = 500000
			parms = rtnlPutAttrU64(parms, 8, want)
			act := rtnlPutAttr(rtnlPutAttrString(nil, 1, "police"), 2, parms)
			opts = rtnlPutAttr(opts, 7, rtnlPutAttr(nil, 1, act))
		}
		f := tcIngressFilter{kind: "u32", protocol: rtnlEthPIP}
		if !f.parseOptions(opts) || f.source != "192.168.43.8" || !f.police || f.policeIndex != 0x17 || !f.drop || f.rate != want {
			t.Errorf("legacy=%t %+v", legacy, f)
		}
	}
}
