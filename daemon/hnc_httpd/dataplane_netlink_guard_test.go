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
