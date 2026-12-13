package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"hnc.io/dpid/activity"
)

// 按 Linux 原生字节序构造带口名的链路和 IPv4 通知，不依赖测试机真实网卡。
func linkWatchMessage(typ uint16, name string) []byte {
	header, attr := syscall.SizeofIfInfomsg, uint16(syscall.IFLA_IFNAME)
	if typ == syscall.RTM_NEWADDR || typ == syscall.RTM_DELADDR {
		header, attr = syscall.SizeofIfAddrmsg, syscall.IFA_LABEL
	}
	attrLen := syscall.SizeofRtAttr + len(name) + 1
	start := syscall.NLMSG_HDRLEN + header
	b := make([]byte, start+(attrLen+3)&^3)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[start:], uint16(attrLen))
	binary.NativeEndian.PutUint16(b[start+2:], attr)
	copy(b[start+syscall.SizeofRtAttr:], name)
	return b
}

func TestIdleLinkBatch(t *testing.T) {
	idle := func() bool { return true }
	active := func() bool { return false }
	for _, typ := range []uint16{syscall.RTM_NEWLINK, syscall.RTM_NEWADDR, syscall.RTM_DELLINK, syscall.RTM_DELADDR} {
		for _, name := range []string{"lo", "rmnet_data2", "rmnet0", "ccmni0", "tun0", "ifb0"} {
			msg := linkWatchMessage(typ, name)
			if linkBatchNeedsWake(msg, idle) || !linkBatchNeedsWake(msg, active) {
				t.Fatalf("%s 事件 %d 仅待机时可过滤", name, typ)
			}
		}
		for _, name := range []string{"wlan0", "ap0", "ap_br_wlan2", "swlan0", "vendor_ap", "ccmni0:1", "rmnet_ap", ""} {
			if !linkBatchNeedsWake(linkWatchMessage(typ, name), idle) {
				t.Fatalf("热点候选或未知接口 %q 的事件 %d 不能过滤", name, typ)
			}
		}
	}
	cell := linkWatchMessage(syscall.RTM_NEWLINK, "ccmni1")
	ap := linkWatchMessage(syscall.RTM_NEWADDR, "wlan2")
	for _, b := range [][]byte{append(cell, ap...), append(ap, cell...), cell[:7], append(cell, ap[:5]...)} {
		if !linkBatchNeedsWake(b, idle) {
			t.Fatal("混合或截断事件应唤醒")
		}
	}
	// 缺少 IFA_LABEL 的旧内核地址事件仍需唤醒。
	addr := linkWatchMessage(syscall.RTM_NEWADDR, "ccmni1")
	binary.NativeEndian.PutUint16(addr[syscall.NLMSG_HDRLEN+syscall.SizeofIfAddrmsg+2:], syscall.IFA_LOCAL)
	if !linkBatchNeedsWake(addr, idle) {
		t.Fatal("缺少口名时不能推断为蜂窝地址")
	}
}

func TestLinkWatchOnlyConfirmedIdle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hnc_state")
	off := activity.Snapshot{OK: true, Level: activity.LevelHotspotOff}
	if linkWatchIdle(off, path) {
		t.Fatal("缺少状态文件不能过滤")
	}
	for _, state := range []string{"", "ACTIVE:wlan0", "PENDING\n"} {
		if err := os.WriteFile(path, []byte(state), 0600); err != nil {
			t.Fatal(err)
		}
		if linkWatchIdle(off, path) != (state == "PENDING\n") {
			t.Fatalf("状态 %q 与待机判定不符", state)
		}
	}
	for _, s := range []activity.Snapshot{{}, {OK: true, Level: activity.LevelNoClients}, {OK: true, Level: activity.LevelHotspotOff, Hotspot: true}} {
		if linkWatchIdle(s, path) {
			t.Fatalf("不可信或非关热点状态不应过滤 %+v", s)
		}
	}
	if !parseScheduleCfg([]byte(`{"hotspot_iface":"auto"}`)).filterNonAP ||
		parseScheduleCfg([]byte(`{"hotspot_iface":"rmnet0"}`)).filterNonAP ||
		parseScheduleCfg([]byte(`{`)).filterNonAP {
		t.Fatal("显式指定特殊接口或配置损坏时应保留通知")
	}
}
