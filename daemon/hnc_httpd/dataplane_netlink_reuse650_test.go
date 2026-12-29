//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

// 前后快照分别构造，写入仅记录报文，不从请求推导读回结果。
func deviceSnapshot650(t *testing.T, up bool) tcBatchFixture {
	t.Helper()
	const rate = 1_250_000
	ticks := tcCalcXmitTime(rate, 25*1024, readPschedTickInUsec())
	msg := testRTNLEncodeClassMsg(7, synthTCClassSpec{ifIndex: 9, handle: 0x10005, parent: rtnlHtbRootCls,
		kind: "htb", rate32: rate, ceil32: rate, buffer: ticks, cbuffer: ticks, quantum: 60000, prio: 3, sentBytes: 100})
	cs, err := parseTCClassDumpMsgs(msg, 9)
	if err != nil {
		t.Fatal(err)
	}
	mark, mask := readDeviceMarkSpec("", 5)
	fw := buildFwFilterMsg(7, 9, rtnlHtbRootMaj, 1, rtnlEthPAll, mark, mask, 0x10005)
	v4, err := buildU32IPv4FilterMsg(7, 9, rtnlHtbRootMaj, 105, net.ParseIP("192.168.43.5"), up, 0x10005)
	if err != nil {
		t.Fatal(err)
	}
	v6, err := BuildU32IPv6FilterMsg(7, 9, rtnlHtbRootMaj, 205, net.ParseIP("2001:db8::5"), up, 0x10005)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(v4[24:], 0x80000800)
	binary.LittleEndian.PutUint32(v6[24:], 0x80100800)
	var fs []tcIngressFilter
	if _, err := parseTCFilterChunk(append(append(fw, v4...), v6...), 7, 9, rtnlHtbRootMaj, &fs); err != nil || len(fs) != 3 {
		t.Fatalf("分类快照错误 %v %+v", err, fs)
	}
	main, _ := deviceLeafHandles(0x10005, up)
	return tcBatchFixture{classes: cs, filters: fs,
		leaves: []rtnlQdiscBrief{{ifIndex: 9, kind: "fq_codel", parent: 0x10005, handle: main}}}
}

// 从单设备入口走到 Netlink 编码及最后读回。模拟套接字没有有效描述符。
func runDeviceLimit650(t *testing.T, before, after tcBatchFixture, up bool, mode string, ack func(tcBatchOp) error) ([]tcBatchOp, error) {
	t.Helper()
	dir := mockOwnedHTBLinks(t, 9)
	iface := "wlan9"
	if up {
		iface = "ifb0"
		nlOwnedIfaceName = func(int) (string, error) { return iface, nil }
		writeFileT(t, filepath.Join(dir, "run", "tc_ifb_root_ifb0"), "9")
	}
	writeFileT(t, filepath.Join(dir, "run", "tc_class_owned_"+iface+".9.5"), "5\n")
	installTCBatchFixtures(t, before, after)
	open, send, dump := nlOpenRuleSocketFn, nlSendSingleRtnlAckFn, nlDumpClassesForRuleFn
	resolve, owned := nlResolveIfaceIndexFn, nlLimitRootOwnedFn
	t.Cleanup(func() {
		nlOpenRuleSocketFn, nlSendSingleRtnlAckFn, nlDumpClassesForRuleFn = open, send, dump
		nlResolveIfaceIndexFn, nlLimitRootOwnedFn = resolve, owned
	})
	nlResolveIfaceIndexFn = func(string) (int, error) { return 9, nil }
	nlLimitRootOwnedFn = func(dir, name string, idx int) bool { return matchesHTBMarker(dir, name, idx, rtnlTcHRoot) }
	nlOpenRuleSocketFn = func() (int, error) { return -1, nil }
	nlDumpClassesForRuleFn = func(idx int) (map[string]HTBClassStat, error) { return nlBatchDumpClassesFn(-1, idx) }
	var sent []tcBatchOp
	nlSendSingleRtnlAckFn = func(fd int, msg []byte, seq uint32) error {
		op, err := decodeTCBatchOp(msg)
		if err != nil || fd != -1 || op.idx != 9 || binary.LittleEndian.Uint32(msg[8:]) != seq {
			t.Fatalf("发送参数错误 %v %+v", err, op)
		}
		sent = append(sent, op)
		if ack != nil {
			return ack(op)
		}
		return nil
	}
	mark, mask := readDeviceMarkSpec(dir, 5)
	err := applyLimitClass(dir, iface, 9, 5, mark, mask, "192.168.43.5", 1_250_000, false, up, tcQoSConfig{mode: mode})
	return sent, err
}

func TestDeviceHTB650Repeated(t *testing.T) {
	for _, tc := range []struct {
		name      string
		up, split bool
	}{
		{"下行", false, false}, {"上行", true, false},
		{"下行分协议", false, true}, {"上行分协议", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := deviceSnapshot650(t, tc.up), deviceSnapshot650(t, tc.up)
			if tc.split {
				for _, s := range []*tcBatchFixture{&before, &after} {
					v6 := s.filters[0]
					v6.priority, v6.protocol = 3, rtnlEthPIPv6
					s.filters[0].protocol = rtnlEthPIP
					s.filters = append(s.filters, v6)
				}
			}
			st := after.classes["1:5"]
			st.SentBytes += 500
			after.classes["1:5"] = st
			sent, err := runDeviceLimit650(t, before, after, tc.up, "compat", nil)
			if err != nil || len(sent) != 0 {
				t.Fatalf("相同设备限速写了 %d 条，%v", len(sent), err)
			}
		})
	}
}

func TestDeviceHTB650ClassRepair(t *testing.T) {
	for _, field := range []string{"rate", "ceil", "buffer", "cbuffer", "quantum", "prio", "level", "missing", "mode", "children", "rejected"} {
		t.Run(field, func(t *testing.T) {
			before, after := deviceSnapshot650(t, false), deviceSnapshot650(t, false)
			mode := "compat"
			st := before.classes["1:5"]
			want := after.classes["1:5"]
			switch field {
			case "rate":
				st.RateBps--
			case "ceil":
				st.CeilBps++
			case "buffer":
				st.Buffer++
			case "cbuffer":
				st.CBuffer--
			case "quantum":
				st.Quantum--
			case "prio":
				st.Prio--
			case "level":
				st.Level++
			case "missing", "rejected":
				st.CBuffer = 0
			case "mode":
				mode = "precise"
				want.Buffer = tcCalcXmitTime(want.RateBps, 10*1024, readPschedTickInUsec())
				want.CBuffer = want.Buffer
			case "children":
				before.classes["1:9e05"] = HTBClassStat{HandleRaw: 0x19e05, ParentRaw: 0x10005}
				before.leaves = nil
			}
			before.classes["1:5"], after.classes["1:5"] = st, want
			sent, err := runDeviceLimit650(t, before, after, false, mode, func(tcBatchOp) error {
				if field == "rejected" {
					return syscall.EPERM
				}
				return nil
			})
			if len(sent) != 1 || sent[0].kind != rtnlNewTClass || (field == "rejected" && !errors.Is(err, syscall.EPERM)) || (field != "rejected" && err != nil) {
				t.Fatalf("只应修复设备类，写入 %d 条，%v", len(sent), err)
			}
			got := sent[0].class
			if got.ParentRaw != want.ParentRaw || got.HandleRaw != want.HandleRaw || got.RateBps != want.RateBps || got.CeilBps != want.CeilBps || got.Buffer != want.Buffer || got.CBuffer != want.CBuffer || got.Prio != want.Prio || got.Quantum != want.Quantum {
				t.Fatalf("类参数有误 %+v", got)
			}
		})
	}
}

func TestDeviceHTB650FilterRepair(t *testing.T) {
	for _, field := range []string{"empty", "legacy", "only4", "only6", "only6all", "split", "fallback", "v4", "stale"} {
		t.Run(field, func(t *testing.T) {
			before, after := deviceSnapshot650(t, false), deviceSnapshot650(t, false)
			ip, v6 := before.filters[0], before.filters[0]
			ip.protocol = rtnlEthPIP
			v6.priority, v6.protocol = 3, rtnlEthPIPv6
			want := []uint16{rtnlEthPAll}
			switch field {
			case "empty", "split", "fallback":
				before.filters = before.filters[1:]
			case "legacy":
				before.filters[0].priority = 50
			case "only4":
				before.filters[0] = ip
				want = []uint16{rtnlEthPIPv6}
			case "only6":
				before.filters[0] = v6
				want = []uint16{rtnlEthPIP}
			case "only6all":
				before.filters[0] = v6
				after.filters = append(after.filters, v6)
				want = []uint16{rtnlEthPIP, rtnlEthPAll}
			case "v4":
				before.filters = append(before.filters[:1], before.filters[2:]...)
				want = []uint16{rtnlEthPIP}
			case "stale":
				before.filters[1].destination = "192.168.43.7"
				want = []uint16{rtnlEthPIP, rtnlEthPIP}
			}
			if field == "only4" || field == "only6" || field == "split" {
				after.filters[0] = ip
				after.filters = append(after.filters, v6)
			}
			if field == "fallback" {
				after.filters = after.filters[1:]
			}
			if field == "split" || field == "fallback" {
				want = []uint16{rtnlEthPAll, rtnlEthPIP, rtnlEthPIPv6}
			}
			sent, err := runDeviceLimit650(t, before, after, false, "compat", func(op tcBatchOp) error {
				if field == "fallback" || field == "split" && op.filter.protocol == rtnlEthPAll ||
					field == "only6all" && op.filter.protocol == rtnlEthPIP {
					return syscall.EINVAL
				}
				return nil
			})
			var got []uint16
			for i, op := range sent {
				got = append(got, op.filter.protocol)
				if field == "stale" && i == 0 {
					if op.kind != rtnlDelTFilter || op.handle != 0x80000800 {
						t.Fatal("换址未按原句柄清理")
					}
				} else if op.kind != rtnlNewTFilter || op.filter.classID != 0x10005 || op.filter.kind == "u32" && op.filter.destination != "192.168.43.5" {
					t.Fatalf("意外写入类型 %d 或分类目标 %x", op.kind, op.filter.classID)
				}
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("分类器写入 %x 期望 %x，%v", got, want, err)
			}
		})
	}
}

func TestDeviceHTB650RefusesUnverified(t *testing.T) {
	for _, field := range []string{"parent", "leaf", "mask", "action", "u32", "duplicate", "direction", "dump", "readback", "lostFW", "lostV6", "lostClass"} {
		t.Run(field, func(t *testing.T) {
			before, after := deviceSnapshot650(t, false), deviceSnapshot650(t, false)
			switch field {
			case "parent":
				st := before.classes["1:5"]
				st.ParentRaw = 0x10006
				before.classes["1:5"] = st
			case "leaf":
				before.leaves[0].handle = 0x55550000
			case "mask":
				before.filters[0].markMask ^= 0x10000
			case "action":
				before.filters[0].hasActions = true
			case "u32":
				before.filters[2].hasActions = true
			case "duplicate":
				before.filters = append(before.filters, before.filters[0])
			case "direction":
				before.filters[1].source, before.filters[1].destination = before.filters[1].destination, ""
			case "dump":
				before.err = errors.New("初读中断")
			case "readback":
				after.err = errors.New("复读中断")
			case "lostFW":
				after.filters = after.filters[1:]
			case "lostV6":
				v6 := before.filters[0]
				v6.priority, v6.protocol = 3, rtnlEthPIPv6
				before.filters[0].protocol, after.filters[0].protocol = rtnlEthPIP, rtnlEthPIP
				before.filters = append(before.filters, v6)
			case "lostClass":
				delete(after.classes, "1:5")
			}
			sent, err := runDeviceLimit650(t, before, after, false, "compat", nil)
			if err == nil || len(sent) != 0 {
				t.Fatalf("归属不明或读回不完整，写入 %d 条，%v", len(sent), err)
			}
		})
	}
}

// 验证内核回传的 tc_ratespec 和实际时钟取整。非默认开销或不完整的
// 扩展仍须保留统计值，但不能只因速率和桶深看似正确就省去写入。
func TestDeviceHTB650RateSpec(t *testing.T) {
	const rate, ceil, burst, cburst, q = 333_125, 872_875, 13 * 1024, 29 * 1024, 4096
	const tick = 15.625
	target := rootDeviceTarget{exists: true, classID: 0x10005}
	for _, field := range []string{"native", "kernel", "rate64", "unknown", "kind", "link", "overhead", "mpu", "align", "cell", "duplicate", "mismatch", "extra"} {
		t.Run(field, func(t *testing.T) {
			opt, _, _ := encodeHTBOpt(rate, ceil, burst, cburst, q, 3, tick)
			attrs := rtnlPutAttrString(nil, rtnlTcaKind, "htb")
			want := false
			switch field {
			case "native", "rate64":
				want = true
			case "kernel":
				for _, off := range []int{0, 12} {
					opt[off], opt[off+4], opt[off+5] = 0, 0, 0
				}
				want = true
			case "kind":
				attrs = nil
			case "link":
				opt[13] = 2
			case "overhead":
				opt[2] = 8
			case "mpu":
				opt[18] = 64
			case "align":
				opt[4] = 0
			case "cell":
				opt[12]++
			case "mismatch":
				opt[8]++
			}
			opts := rtnlPutAttr(nil, rtnlTcaHtbParms, opt[:])
			switch field {
			case "unknown":
				opts = rtnlPutAttrU32(opts, 17, 0)
			case "duplicate":
				opts = rtnlPutAttr(opts, rtnlTcaHtbParms, opt[:])
			case "rate64", "mismatch":
				opts = rtnlPutAttr(opts, 8, nil)
				opts = rtnlPutAttrU64(opts, rtnlTcaHtbRate64, rate)
				opts = rtnlPutAttrU64(opts, rtnlTcaHtbCeil64, ceil)
			case "extra":
				attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)
			}
			attrs = rtnlPutAttr(attrs, rtnlTcaOptions|nlaFNested, opts)
			msg := rtnlBuildTCMsg(rtnlNewTClass, rtnlFMulti, 7, 9, target.classID, rtnlHtbRootCls, 0, attrs)
			cs, err := parseTCClassDumpMsgs(msg, 9)
			st := cs["1:5"]
			if err != nil || st.RateBps != rate || st.CeilBps != ceil {
				t.Fatalf("统计读取有误 %+v %v", st, err)
			}
			if target.matchesClass(st, rate, ceil, burst, cburst, q, tick) != want ||
				target.matchesClass(st, rate, ceil, burst, cburst+1024, q, tick) ||
				target.matchesClass(st, rate, ceil, burst, cburst, q, tick+0.1) {
				t.Fatalf("错误接受或拒绝设备类 %+v", st)
			}
		})
	}
}

func TestDeviceHTB650RawFilter(t *testing.T) {
	mark, mask := readDeviceMarkSpec("", 5)
	for _, field := range []string{"normal", "unknown", "duplicate", "action", "indev", "options", "chain", "badChain"} {
		t.Run(field, func(t *testing.T) {
			attrs := rtnlPutAttrString(nil, rtnlTcaKind, "fw")
			opts := rtnlPutAttrU32(nil, rtnlTcaFwMask, mask)
			opts = rtnlPutAttrU32(opts, rtnlTcaFwClassID, 0x10005)
			switch field {
			case "unknown":
				opts = rtnlPutAttrU32(opts, 12, 0)
			case "duplicate":
				opts = rtnlPutAttrU32(opts, rtnlTcaFwMask, mask)
			case "action":
				opts = rtnlPutAttr(opts, 4, rtnlPutAttr(nil, 1, rtnlPutAttrString(nil, 1, "gact")))
			case "indev":
				opts = rtnlPutAttrString(opts, 3, "wlan2")
			case "options":
				attrs = rtnlPutAttr(attrs, rtnlTcaOptions, rtnlPutAttrString(opts, 3, "wlan2"))
			case "chain":
				attrs = rtnlPutAttrU32(attrs, 11, 1)
				attrs = rtnlPutAttrU32(attrs, 11, 0)
			case "badChain":
				attrs = rtnlPutAttr(attrs, 11, []byte{0})
			}
			attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)
			info := uint32(1<<16) | uint32(rtnlHtons(rtnlEthPAll))
			msg := rtnlBuildTCMsg(rtnlNewTFilter, rtnlFMulti, 7, 9, mark, rtnlHtbRootMaj, info, attrs)
			var fs []tcIngressFilter
			_, err := parseTCFilterChunk(msg, 7, 9, rtnlHtbRootMaj, &fs)
			target := rootDeviceTarget{mid: 5, classID: 0x10005, mark: mark, mask: mask, exists: true}
			if err == nil {
				err = target.inspectFilters(deviceRootFilters(fs))
			}
			if (err == nil) != (field == "normal") || err == nil && target.fw4 != rtnlEthPAll {
				t.Fatalf("分类签名核验有误 %+v %v", fs, err)
			}
		})
	}
}
