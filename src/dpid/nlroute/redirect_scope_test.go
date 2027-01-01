package nlroute

import (
	"encoding/binary"
	"testing"
)

// 实际 tc_u32_sel、动作与协议分开编码，检查看门狗不会将单地址镜像误作整口重定向。
func TestMirredNeedsFullSelector(t *testing.T) {
	rule := func(pref, proto uint16, narrow bool) TFilter {
		sel := make([]byte, 32)
		sel[0], sel[2] = 1, 1
		if narrow {
			binary.LittleEndian.PutUint32(sel[16:], 0xffffffff)
			sel[24] = 12
		}
		opts := append(buildRawAttr(5, sel), buildRawAttr(tcaU32Act, buildMirredActionSlot(1, 7, 1, false))...)
		m := append(buildTcFilterMsg(4, TC_H_CLSACT_INGRESS, 1, pref, proto), append(buildAttr("u32"), buildRawAttr(tcaOptions, opts)...)...)
		fs, _, err := parseFilterMsgs(buildMsg(rtmNewTFilter, m))
		if err != nil || len(fs) != 1 {
			t.Fatal(err)
		}
		return fs[0]
	}
	ip, ip6 := rule(2, 8, false), rule(3, 0xdd86, false)
	if !ingressRedirectReady([]TFilter{ip, ip6}, 7) {
		t.Fatal("完整入口未通过")
	}
	for _, bad := range [][]TFilter{{rule(2, 8, true), ip6}, {ip, rule(3, 0xdd86, true)}, {ip}, {rule(2, 0x608, false)}, {ip, rule(6, 0xdd86, false)}} {
		if ingressRedirectReady(bad, 7) {
			t.Errorf("误报完整入口 %+v", bad)
		}
	}
}

func TestMirredConflict(t *testing.T) {
	all := TFilter{Kind: "matchall", Parent: TC_H_CLSACT_INGRESS, Prio: 2, Proto: 3, MirredIfIndex: 7, MirredEAction: 1}
	other := all
	other.Prio, other.MirredIfIndex = 1, 8
	if ingressRedirectReady([]TFilter{other, all}, 7) {
		t.Error("更早的规则已把流量送往其他接口")
	}
	other.Chain = 1
	if !ingressRedirectReady([]TFilter{other, all}, 7) {
		t.Error("非默认链不应干扰入口")
	}
}
