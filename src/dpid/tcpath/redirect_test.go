package tcpath

import (
	"strings"
	"testing"
)

func TestRedirectCoverageFromIPRoute2(t *testing.T) {
	// 实机 iproute2 在无终止类时保留空 flowid，随后输出 not_in_hw。
	const v4 = "filter protocol ip pref 2 u32 chain 0\n" +
		"filter protocol ip pref 2 u32 chain 0 fh 800: ht divisor 1\n" +
		"filter protocol ip pref 2 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 terminal flowid not_in_hw\n" +
		"  match 00000000/00000000 at 0\n" +
		"  action order 1: mirred (Egress Redirect to device ifb0) stolen\n  index 1 ref 1 bind 1\n"
	v6 := strings.ReplaceAll(v4, "protocol ip pref 2", "protocol ipv6 pref 3")
	if !FromText(v4+v6).Complete(true) || !FromText(v4).Complete(false) || FromText(v4).Complete(true) || FromText(v6).Complete(false) {
		t.Fatal("双栈与明确禁用 IPv6 的入口判据不一致")
	}
	for _, tc := range []struct{ old, new string }{
		{"protocol ipv6", "protocol arp"},
		{"chain 0", "chain 1"},
		{"pref 3", "pref 4"},
		{"00000000/00000000", "20010db8/ffffffff"},
		{"at 0", "at 12"},
		{"terminal", "skip_sw terminal"},
		{"flowid not_in_hw", "flowid 1:15 not_in_hw"},
		{"action order", "action order 1: skbedit priority 1:1 pipe\naction order"},
		{"stolen", "pipe"},
		{"ifb0", "ifb01"},
		{"Egress Redirect", "Ingress Redirect"},
		{"mirred", "mirred (Egress Mirror to device ifb0) pipe mirred"},
	} {
		if FromText(v4 + strings.ReplaceAll(v6, tc.old, tc.new)).Complete(true) {
			t.Errorf("不应通过 %s", tc.new)
		}
	}
}

func TestRedirectU32Any(t *testing.T) {
	sel := make([]byte, 32)
	sel[0] = 1
	sel[2] = 1
	if !U32Any(sel) {
		t.Fatal("零掩码终止键必须有效")
	}
	for _, offset := range []int{0, 2, 16, 20, 24, 28} {
		v := append([]byte(nil), sel...)
		v[offset]++
		if U32Any(v) {
			t.Errorf("不应接受偏移 %d 的变化", offset)
		}
	}
}

func TestRedirectConflict(t *testing.T) {
	const all = "filter protocol all pref 2 matchall chain 0 handle 0x1\n action order 1: mirred (Egress Redirect to device ifb0) stolen\n"
	const ip = "filter protocol ip pref 2 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 terminal flowid not_in_hw\n match 00000000/00000000 at 0\n action order 1: mirred (Egress Redirect to device ifb0) stolen\n"
	v6 := strings.Replace(ip, "protocol ip pref 2", "protocol ipv6 pref 3", 1)
	before := strings.NewReplacer("pref 2", "pref 1", "ifb0", "ifb1").Replace(all)
	narrow := strings.NewReplacer("800::800 order 2048", "800::700 order 1792", "00000000/00000000 at 0", "c0000205/ffffffff at 12", "ifb0", "ifb1").Replace(ip)
	for _, tc := range []struct {
		name, dump  string
		dual, valid bool
	}{
		{"earlier", before + all, true, false},
		{"unordered", all + before, true, false},
		{"bpf", "filter protocol all pref 1 bpf chain 0 handle 0x1 hnc_clsact direct-action\n" + all, true, true},
		{"same-priority", narrow + ip + v6, true, false},
		{"same-v6", ip + strings.Replace(narrow, "protocol ip pref 2", "protocol ipv6 pref 3", 1) + v6, true, false},
		{"v6-disabled", strings.Replace(before, "protocol all", "protocol ipv6", 1) + ip, false, true},
		{"other-chain", strings.Replace(before, "chain 0", "chain 1", 1) + all, true, true},
		{"other-family", strings.Replace(before, "protocol all", "protocol arp", 1) + all, true, true},
		{"later", all + strings.Replace(before, "pref 1", "pref 3", 1), true, true},
		{"mirror", strings.NewReplacer("Redirect", "Mirror", "stolen", "pipe").Replace(before) + all, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromText(tc.dump).Complete(tc.dual); got != tc.valid {
				t.Fatalf("入口完整=%v，预期=%v：%s", got, tc.valid, tc.dump)
			}
		})
	}
}
