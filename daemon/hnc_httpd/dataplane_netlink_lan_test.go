//go:build linux || android

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLANFastlaneNeverBuildsPriorityDelete(t *testing.T) {
	lan, err := BuildLANFastlaneNetlinkBatch(9, []string{"192.168.43.1/24"}, pschedDefaultTickUsec)
	if err != nil {
		t.Fatal(err)
	}
	app, err := BuildAppQoSSubtreeNetlinkBatch(9, 5, 1250000, 1250000, 0x850000, 0xff0000, QoSDynamicRatios{}, pschedDefaultTickUsec)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][][]byte{"LAN": lan, "app": app} {
		for _, m := range b {
			if binary.LittleEndian.Uint16(m[4:]) == rtnlDelTFilter && binary.LittleEndian.Uint32(m[24:]) == 0 {
				t.Errorf("%s builder emits broad delete at pref %d", name, binary.LittleEndian.Uint32(m[32:])>>16)
			}
		}
	}
	orig := nlBatchSendAckFn
	t.Cleanup(func() { nlBatchSendAckFn = orig })
	calls := 0
	nlBatchSendAckFn = func(int, []byte, uint32) error { calls++; return nil }
	_, err = nlSendBatchWithCompatFallback(-1, [][]byte{buildDelFilterMsg(1, 9, 0x10000, 0, 2, rtnlEthPIP, "")}, true)
	if err == nil || calls != 0 {
		t.Fatalf("broad deletion sent %d err=%v", calls, err)
	}
}

func TestLANFastlaneSubnetScope(t *testing.T) {
	for _, cidr := range []string{"10.1.2.3/8", "172.31.255.255/12", "192.168.4.2/16", "100.64.0.1/10", "172.20.1.2/30"} {
		if _, _, _, ok := v6NormalizeSubnetV4(cidr); !ok {
			t.Errorf("rejected private network %q", cidr)
		}
	}
	for _, cidr := range []string{"192.168.43.1/8", "192.168.4.1/15", "172.31.255.255/11", "100.64.0.1/9", "8.8.8.8/16", "10.1.1.2/7"} {
		if subnet, _, _, ok := v6NormalizeSubnetV4(cidr); ok {
			t.Errorf("%q includes public addresses via %s", cidr, subnet)
		}
		if b, e := BuildLANFastlaneNetlinkBatch(9, []string{cidr}, pschedDefaultTickUsec); e == nil || len(b) > 0 {
			t.Errorf("unsafe scope %s: %d operations err=%v", cidr, len(b), e)
		}
	}
	tooMany := make([]string, 0, 17)
	for i := 0; i < 17; i++ {
		tooMany = append(tooMany, fmt.Sprintf("10.0.%d.1/24", i))
	}
	if b, e := BuildLANFastlaneNetlinkBatch(9, tooMany, pschedDefaultTickUsec); e == nil || len(b) > 0 {
		t.Errorf("unbounded subnet expansion: %d operations err=%v", len(b), e)
	}
}

func lanReadbackFixture(t *testing.T, split bool, leaf string) tcBatchFixture {
	t.Helper()
	signature := tcIngressFilter{priority: 1, protocol: rtnlEthPAll, kind: "fw", handle: 0xfe0000, markMask: 0xff0000, classID: 0x1fffe}
	rows := []tcIngressFilter{signature}
	if split {
		rows[0].protocol = rtnlEthPIP
		signature.protocol = rtnlEthPIPv6
		signature.priority = 3
		rows = append(rows, signature)
	}
	key := []byte{255, 255, 255, 0, 192, 168, 43, 0, 12, 0, 0, 0, 0, 0, 0, 0,
		255, 255, 255, 0, 192, 168, 43, 0, 16, 0, 0, 0, 0, 0, 0, 0}
	rows = append(rows, tcIngressFilter{priority: 2, protocol: rtnlEthPIP, kind: "u32", handle: 0x80000801, classID: 0x1fffe, selector: string(key)})
	return tcBatchFixture{
		classes: map[string]HTBClassStat{"1:fffe": {ClassID: "1:fffe", HandleRaw: 0x1fffe, ParentRaw: 0x10001, RateBps: 312500000, CeilBps: 312500000}},
		leaves:  []rtnlQdiscBrief{{ifIndex: 9, parent: 0x1fffe, handle: 0xfffe0000, kind: leaf}},
		filters: rows,
	}
}

func TestLANFastlaneGuardAndNoChurn(t *testing.T) {
	d := mockOwnedHTBLinks(t, 9)
	b, err := BuildLANFastlaneNetlinkBatch(9, []string{"192.168.43.1/24"}, pschedDefaultTickUsec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		edit func(*tcBatchFixture)
		ok   bool
	}{
		{"unchanged legacy", func(*tcBatchFixture) {}, true},
		{"foreign class", func(v *tcBatchFixture) { v.filters = nil }, false},
		{"wrong mask", func(v *tcBatchFixture) { v.filters[0].markMask = 0xffff0000 }, false},
		{"foreign leaf", func(v *tcBatchFixture) { v.leaves[0].handle = 0x12340000 }, false},
		{"leaf belongs elsewhere", func(v *tcBatchFixture) { v.leaves[0].parent = 0x10005 }, false},
		{"own handle unknown kind", func(v *tcBatchFixture) { v.leaves[0].kind = "netem" }, false},
		{"different class owns selector", func(v *tcBatchFixture) { v.filters[2].classID = 0x10005 }, false},
		{"filter actions", func(v *tcBatchFixture) { v.filters[2].hasActions = true }, false},
		{"unsigned pair", func(v *tcBatchFixture) { v.filters[2].selector = "bad" }, false},
		{"foreign descendant", func(v *tcBatchFixture) {
			v.classes["1:7"] = HTBClassStat{ClassID: "1:7", HandleRaw: 0x10007, ParentRaw: 0x1fffe}
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := lanReadbackFixture(t, true, "sfq")
			tt.edit(&v)
			installTCBatchFixtures(t, v, v)
			writes := 0
			nlBatchSendAckFn = func(int, []byte, uint32) error { writes++; return nil }
			e := applyOwnedLANFastlaneOnSocket(d, -1, 9, b)
			if (e == nil) != tt.ok || writes != 0 {
				t.Fatalf("writes=%d err=%v", writes, e)
			}
		})
	}
}

func TestLANFastlaneSelectiveRemovalAndReadback(t *testing.T) {
	d := mockOwnedHTBLinks(t, 9)
	b, err := BuildLANFastlaneNetlinkBatch(9, []string{"192.168.43.1/24"}, pschedDefaultTickUsec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name  string
		stale bool
	}{
		{"confirmed", false}, {"ignored delete", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := lanReadbackFixture(t, false, "fq_codel")
			other := tcIngressFilter{priority: 2, protocol: rtnlEthPIP, kind: "u32", handle: 0x80000804, classID: 0x10005}
			v.filters = append(v.filters, other)
			before := v
			old := v.filters[1]
			old.handle = 0x80000803
			// 老版本曾产生 192.0.0.0/8，必须在有完整 HNC 签名时精确清除。
			k := []byte(old.selector)
			k[1], k[2], k[5], k[6] = 0, 0, 0, 0
			old.selector = string(k)
			before.filters = append(before.filters, old)
			if tt.stale {
				v = before
			}
			installTCBatchAt(t, before, v, 2)
			writes := 0
			nlBatchSendAckFn = func(_ int, m []byte, _ uint32) error {
				writes++
				if binary.LittleEndian.Uint16(m[4:]) != rtnlDelTFilter || binary.LittleEndian.Uint32(m[24:]) != old.handle {
					t.Fatalf("wrong deletion: %x", m)
				}
				return nil
			}
			e := applyOwnedLANFastlaneOnSocket(d, -1, 9, b)
			if (e != nil) != tt.stale || writes != 1 {
				t.Fatalf("writes=%d err=%v", writes, e)
			}
		})
	}
}

func TestLANFastlaneReconcileLockBoundary(t *testing.T) {
	probe, read, ip, restore, ipt := v6CollectProbeInputsFn, v6ReadLiveIPRulesFn, v6ExecTun0IPCmdFn, v6ExecTun0IptRestoreFn, v6ExecTun0IptCmdFn
	force, engine := v6Tun0ForceDataplane, globalV6MultiIface
	t.Cleanup(func() {
		v6CollectProbeInputsFn, v6ReadLiveIPRulesFn, v6ExecTun0IPCmdFn, v6ExecTun0IptRestoreFn, v6ExecTun0IptCmdFn = probe, read, ip, restore, ipt
		v6Tun0ForceDataplane, globalV6MultiIface = force, engine
	})
	dir := t.TempDir()
	s := &server{hncDir: dir}
	owner := filepath.Join(dir, "run", "tc_action.lock", "owner")
	v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return []V6IfaceProbeInput{} }
	v6ReadLiveIPRulesFn = func() ([]string, string, bool) { return nil, "", true }
	v6ExecTun0IPCmdFn = func(...string) (string, error) { t.Fatal("unexpected ip write"); return "", os.ErrPermission }
	v6ExecTun0IptRestoreFn = func([]byte) error { t.Fatal("unexpected iptables write"); return os.ErrPermission }
	v6Tun0ForceDataplane = true
	for _, origin := range []string{"multi_iface", "v6_full_restore"} {
		globalV6MultiIface = &v6MultiIfaceEngine{}
		calls := 0
		v6ExecTun0IptCmdFn = func(...string) (string, error) {
			calls++
			b, e := os.ReadFile(owner)
			if e != nil || !strings.Contains(string(b), " "+origin+" ") {
				t.Fatalf("missing lock during reconciliation: %q %v", b, e)
			}
			return "-P PREROUTING ACCEPT\n-P FORWARD ACCEPT", nil
		}
		if origin == "multi_iface" {
			if _, err := s.ReconcileMultiDownstreamV6(); err != nil {
				t.Fatal(err)
			}
		} else {
			unlock, e := acquireNativeDataplaneLock(dir, origin)
			if e != nil {
				t.Fatal(e)
			}
			func() {
				defer unlock()
				if _, err := v6ReconcileRestoreFn(s); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(owner); err != nil {
					t.Fatal("restore lock released too early")
				}
			}()
		}
		if _, e := os.Stat(owner); !os.IsNotExist(e) || calls == 0 {
			t.Fatalf("missing reconciliation or stale %s lock", origin)
		}
	}
}
