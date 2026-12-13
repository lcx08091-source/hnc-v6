//go:build linux || android

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	oldLeaseMAC   = "02:00:00:00:00:05"
	newLeaseMAC   = "02:00:00:00:00:06"
	extraLeaseMAC = "02:00:00:00:00:07"
	oldLeaseIP    = "192.168.43.55"
)

func TestRestoreBindingDesire(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	orig := nativeDumpIPv6NeighFn
	t.Cleanup(func() { nativeDumpIPv6NeighFn = orig })
	nativeDumpIPv6NeighFn = func(map[int]bool) (map[string][]net.IP, error) { return nil, nil }
	const rootJSON = `{"devices":{"02:00:00:00:00:05":{"ip":"192.168.43.55","mark_id":5,"limit_enabled":true,"down_mbps":5,"up_mbps":0}},"blacklist":["02:00:00:00:00:05"]}`
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), rootJSON)
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"02:00:00:00:00:05":{"ip":"192.168.43.55","online":false},"02:00:00:00:00:06":{"ip":"192.168.43.55","online":true}}`)
	root, err := rulesStore.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	expired := map[string]string{newLeaseMAC: oldLeaseIP}
	get := func(name string, v4 []byte) {
		t.Helper()
		s := string(v4)
		if strings.Contains(s, oldLeaseIP) || !strings.Contains(s, "-A HNC_MARK -m mac --mac-source "+oldLeaseMAC) || !strings.Contains(s, "-A HNC_CTRL -m mac --mac-source "+oldLeaseMAC) {
			t.Errorf("%s must preserve MAC-only protection without retired address:\n%s", name, v4)
		}
	}
	v4, _ := buildFirewallPayloadsWithIPv6(dir, root, expired, map[string][]string{}, false)
	get("replay", v4)
	v4, _ = buildFirewallPayloadsWithIPv6(dir, root, map[string]string{oldLeaseMAC: oldLeaseIP, newLeaseMAC: oldLeaseIP}, map[string][]string{}, false)
	get("conflicting live map", v4)
	v4, _, err = buildDeviceFirewallRestorePayloads(dir, "wlan2", extraLeaseMAC, "", 7, true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	get("unrelated change", v4)
	v4, _, err = buildDeviceFirewallRestorePayloads(dir, "wlan2", oldLeaseMAC, oldLeaseIP, 5, true, true, false)
	if err == nil {
		get("stale target override", v4)
	}
	for _, mode := range []string{"pending", "disabled", "delay-disabled"} {
		d := root["devices"].(map[string]any)[oldLeaseMAC].(map[string]any)
		d["limit_enabled"] = mode == "pending"
		d["limit_pending_sync"] = mode == "pending"
		d["delay_enabled"] = false
		if mode == "delay-disabled" {
			d["delay_ms"] = 200
		}
		v4, _ = buildFirewallPayloadsWithIPv6(dir, root, expired, map[string][]string{}, false)
		if strings.Contains(string(v4), "-A HNC_MARK ") {
			t.Errorf("%s regained a mark: %s", mode, v4)
		}
		if !strings.Contains(string(v4), "-A HNC_CTRL -m mac --mac-source "+oldLeaseMAC) {
			t.Error("mark removal lost independent blacklist")
		}
	}
}

func TestRestoreBindingIPv6(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	root := map[string]any{"blacklist": []any{oldLeaseMAC}}
	origDump, origIndex := nativeDumpIPv6NeighFn, v6ResolveIfaceIndexFn
	t.Cleanup(func() { nativeDumpIPv6NeighFn = origDump; v6ResolveIfaceIndexFn = origIndex })
	v6ResolveIfaceIndexFn = func(name string) (int, error) { return 42, nil }
	now := int64(bootUptime() / time.Second)
	if err := writeNativeV6SyncSnapshot(dir, "wlan2", oldLeaseMAC, 5, false, []string{"fd42::5", "fd42::8"}, now, 41, 0); err != nil {
		t.Fatal(err)
	}
	nativeDumpIPv6NeighFn = func(map[int]bool) (map[string][]net.IP, error) {
		return map[string][]net.IP{newLeaseMAC: {net.ParseIP("fd42::5")}, oldLeaseMAC: {net.ParseIP("fd42::6")}}, nil
	}
	for _, scope := range []string{"full", "one"} {
		var out []byte
		if scope == "full" {
			_, out = buildFirewallPayloadsWithIPv6(dir, root, map[string]string{}, map[string][]string{newLeaseMAC: {"fd42:0::5", "fd42::7"}, oldLeaseMAC: {"fd42::6", "fd42:0::7"}}, false)
		} else {
			var err error
			_, out, err = buildDeviceFirewallRestorePayloads(dir, "wlan2", oldLeaseMAC, "", 0, false, true, false)
			if err != nil {
				t.Fatal(err)
			}
		}
		s := string(out)
		if !strings.Contains(s, "-d fd42::6/128") || strings.Count(s, "-d ") != 1 {
			t.Errorf("%s duplicate, retired or transferred IPv6 leaked: %s", scope, s)
		}
	}
}

func TestRestoreBindingCorruptInput(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{")
	if _, _, err := buildDeviceFirewallRestorePayloads(dir, "wlan2", oldLeaseMAC, "", 5, true, false, false); err == nil {
		t.Fatal("invalid device source must not silently replace unrelated rules")
	}
}

// 即使另一个 MAC 的声明排在它的第 17 个地址，裁剪前也必须发现冲突。
func TestNeighborDumpRefusesPartialIdentity(t *testing.T) {
	var blob []byte
	for i := 0; i < 17; i++ {
		blob = append(blob, encodeTestNeighIPv6Msg(11, nudReachable, fmt.Sprintf("fd42::%x", i+1), oldLeaseMAC, uint32(i))...)
	}
	blob = append(blob, encodeTestNeighIPv6Msg(12, nudReachable, "fd42::11", newLeaseMAC, 1)...)
	done := buildTestNLMsgDone(0)
	got, ok, err := parseIPv6NeighDumpMsgs(append(blob, done...), map[int]bool{11: true, 12: true})
	if err != nil || !ok || len(got[oldLeaseMAC]) != 16 || len(got[newLeaseMAC]) != 0 {
		t.Errorf("lost conflict before ranking %+v %v", got, err)
	}
	for _, fault := range []string{"interrupted", "overrun", "status", "attr"} {
		d := append([]byte{}, done...)
		prefix := append([]byte{}, blob...)
		switch fault {
		case "interrupted":
			binary.LittleEndian.PutUint16(d[6:], 0x10)
		case "overrun":
			binary.LittleEndian.PutUint16(d[4:], 4)
			d = append(d, done...)
		case "status":
			binary.LittleEndian.PutUint32(d[16:], 0xfffffffb)
		case "attr":
			binary.LittleEndian.PutUint16(prefix[28:], 0xfff0)
		}
		if _, ok, err := parseIPv6NeighDumpMsgs(append(prefix, d...), map[int]bool{11: true, 12: true}); ok || err == nil {
			t.Errorf("%s accepted as complete", fault)
		}
	}
}
