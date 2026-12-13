//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// 仅替换底层读写，独占报文、分类器归属、锁和根标记仍经过生产路径。
// 同时模拟相同形状的竞争者，确认不能用另一接口的 ACK 或旧代次删除它。
func TestExpressRecoveryOwnership(t *testing.T) {
	for _, mode := range []string{"first-fw", "down-exists", "up-exists", "ack-with-error", "missing-ack", "changed-default", "changed-index", "changed-marker", "changed-lock", "changed-root", "foreign-child", "foreign-prio", "delete-silent"} {
		t.Run(mode, func(t *testing.T) {
			dir := mockOwnedHTBLinks(t, 9)
			run := filepath.Join(dir, "run")
			writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:wlan9\n")
			writeFileT(t, filepath.Join(run, "tc_ifb_root_ifb0"), "10")
			release, err := acquireNativeDataplaneLock(dir, "express_test")
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			idx := map[string]int{"wlan9": 9, "ifb0": 10}
			h := dpTierHooks{ifaceIndex: func(name string) (int, error) { return idx[name], nil }}
			cs := map[int]map[string]HTBClassStat{9: mockHTBRootClasses(), 10: mockHTBRootClasses()}
			old := inspectV6SpecialClass
			defer func() { inspectV6SpecialClass = old }()
			inspectV6SpecialClass = func(d, dev string, i, fd int, spec v6SpecialClassSpec) (v6SpecialState, error) {
				return inspectV6SpecialTree(d, dev, i, spec, mockHTBRootQdiscs(i), cs[i], nil)
			}
			sig, ok := tierSignature(h, dir, "wlan9")
			if !ok {
				t.Fatal("missing generation")
			}
			var sides []expressSide
			for _, name := range []string{"wlan9", "ifb0"} {
				s, e := newExpressSide(dir, name, idx[name], 42, name == "ifb0", true, v6ExpressDefaultMark, v6SpecialFilterMask, 5000)
				if e != nil {
					t.Fatal(e)
				}
				sides = append(sides, s)
			}
			var deleted []int
			mutated := false
			h.applyBatchOnSock = func(fd int, msgs [][]byte) (int, error) {
				m := msgs[0]
				kind := binary.LittleEndian.Uint16(m[4:])
				i := int(binary.LittleEndian.Uint32(m[20:]))
				id := binary.LittleEndian.Uint32(m[24:])
				switch kind {
				case rtnlNewTClass:
					if len(msgs) != 1 || id != 0x18010 || binary.LittleEndian.Uint16(m[6:])&(syscall.NLM_F_EXCL|syscall.NLM_F_REPLACE) != syscall.NLM_F_EXCL {
						t.Fatalf("not a single exclusive class: count=%d id=%x", len(msgs), id)
					}
					cs[i]["1:8010"] = HTBClassStat{ClassID: "1:8010", ParentRaw: rtnlHtbRootCls, HandleRaw: 0x18010, RateBps: 1250000, CeilBps: 1250000}
					if i == 9 && mode == "changed-default" {
						d := cs[i]["1:9999"]
						d.RateBps--
						cs[i]["1:9999"] = d
					}
					if i == 9 && mode == "down-exists" || i == 10 && mode == "up-exists" {
						return 0, syscall.EEXIST
					}
					if mode == "missing-ack" {
						return 0, nil
					}
					if mode == "ack-with-error" {
						return 1, syscall.EPERM
					}
					return 1, nil
				case rtnlNewTFilter:
					mutated = true
					switch mode {
					case "changed-index":
						idx["ifb0"] = 11
					case "changed-marker", "changed-lock":
						path := filepath.Join(run, "tc_root_owned_wlan9")
						if mode == "changed-lock" {
							path = filepath.Join(run, "tc_action.lock", "owner")
						}
						data, e := os.ReadFile(path)
						if e != nil {
							t.Fatal(e)
						}
						if e := writeFileAtomicWithPerm(path, data, 0600); e != nil {
							t.Fatal(e)
						}
					case "changed-root":
						c := cs[9]["1:1"]
						c.RateBps--
						cs[9]["1:1"] = c
					case "foreign-child":
						cs[9]["1:a001"] = HTBClassStat{HandleRaw: 0x1a001, ParentRaw: 0x18010}
					case "foreign-prio":
						c := cs[9]["1:8010"]
						c.Prio++
						cs[9]["1:8010"] = c
					}
					return 0, syscall.EPERM
				case rtnlDelTClass:
					if len(msgs) != 1 || id != 0x18010 {
						t.Fatalf("unrelated delete: %x", id)
					}
					deleted = append(deleted, i)
					if mode != "delete-silent" {
						delete(cs[i], "1:8010")
					}
					return 1, nil
				default:
					t.Fatalf("unexpected kind %d", kind)
				}
				return 0, nil
			}
			wrote, err := executeExpress(&DataplaneActor{}, h, dir, 42, sides, sig)
			if !wrote || err == nil {
				t.Fatalf("denial hidden wrote=%v err=%v", wrote, err)
			}
			if mode != "missing-ack" && mode != "changed-default" {
				cause := syscall.EPERM
				if mode == "down-exists" || mode == "up-exists" {
					cause = syscall.EEXIST
				}
				if !errors.Is(err, cause) {
					t.Fatalf("lost original failure %v: %v", cause, err)
				}
			}
			want := ""
			switch mode {
			case "first-fw", "delete-silent":
				want = "du"
			case "up-exists", "ack-with-error", "changed-default":
				want = "d"
			case "changed-root", "foreign-prio", "foreign-child":
				want = "u"
			}
			got := ""
			for _, i := range deleted {
				if i == 9 {
					got += "d"
				} else if i == 10 {
					got += "u"
				} else {
					t.Fatal(i)
				}
			}
			if got != want {
				t.Fatalf("cleanup %q want %q err=%v", got, want, err)
			}
			if (mode == "up-exists" || mode == "down-exists" || mode == "missing-ack" || mode == "ack-with-error" || mode == "changed-default") == mutated {
				t.Fatalf("invalid second phase mutated=%v", mutated)
			}
			if mode == "delete-silent" {
				// 没有本次补偿凭证的最终读回必须重新拒绝两个无签名槽。
				if strings.Count(err.Error(), "failed recovery readback") != 2 || strings.Count(err.Error(), "missing filter signature on 1:8010") != 2 {
					t.Fatal(err)
				}
				for _, m := range cs {
					if _, ok := m["1:8010"]; !ok {
						t.Fatal("fixture lost unsigned class")
					}
				}
			}
		})
	}
}

func TestExpressInterruptedLegacyProof(t *testing.T) {
	dir := mockOwnedHTBLinks(t, 9)
	cs := mockHTBRootClasses()
	cs["1:10"] = HTBClassStat{ClassID: "1:10", HandleRaw: 0x10010, ParentRaw: rtnlHtbRootCls, RateBps: 1250000, CeilBps: 1250000}
	qs := append(mockHTBRootQdiscs(9), rtnlQdiscBrief{ifIndex: 9, parent: 0x10010, handle: 0x10100000, kind: "fq_codel"})
	spec := v6SpecialClassSpec{classID: 0x18010, leafHandle: 0x80100000, mark: 0x1000000, mask: v6SpecialFilterMask, prio4: 4, prio6: 5, legacyClassID: 0x10010, legacyLeaf: 0x10100000}
	ip := tcIngressFilter{kind: "fw", priority: 2, protocol: rtnlEthPIP, handle: spec.mark, markMask: DefaultAppQoSMarkMask, classID: 0x10010}
	ip6 := ip
	ip6.protocol, ip6.priority = rtnlEthPIPv6, 4
	read := func(fs ...tcIngressFilter) (v6SpecialState, error) {
		return inspectV6SpecialTree(dir, "wlan9", 9, spec, qs, cs, fs)
	}
	if _, err := read(ip); err == nil {
		t.Fatal("claimed partial class without proof")
	}
	before, e := read(ip, ip6)
	if e != nil {
		t.Fatal(e)
	}
	spec.unfinishedClass = &before.legacy
	if _, err := read(ip); err != nil {
		t.Fatal(err)
	}
	if _, err := read(ip6); err != nil {
		t.Fatal(err)
	}
	changed := ip
	changed.markMask = spec.mask
	if _, err := read(changed); err == nil {
		t.Fatal("accepted changed mask")
	}
	dev := tcIngressFilter{kind: "fw", priority: 1, protocol: rtnlEthPAll, handle: 0x8a0000, markMask: 0xff0000, classID: 0x10010}
	if _, err := read(ip, dev); err == nil {
		t.Fatal("accepted device-owned class")
	}
	qs[1].kind = "sfq"
	if _, err := read(ip); err == nil {
		t.Fatal("accepted replaced leaf")
	}
	qs[1].kind = "fq_codel"
	c := cs["1:10"]
	c.RateBps--
	cs["1:10"] = c
	if _, err := read(ip); err == nil {
		t.Fatal("accepted changed rate")
	}
}

func TestExpressFreshAndSteadyTier3Budgets(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		count       int
	}{
		{"fresh", "", 3}, {"cold legacy", "legacy", 3}, {"active legacy", "legacy-active", 1}, {"rate", "active", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			actor := NewDataplaneActor()
			defer actor.Close()
			installExpressReadbacks(t, dir,
				expressReadback{160000, 40000, 160000, 40000, tc.state},
				expressReadback{160000, 40000, 85000, 40000, "active"},
				expressReadback{160000, 40000, 85000, 40000, "active"})
			var calls []string
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.openSocket = func() (int, error) { return -1, syscall.EPERM }
				h.ifaceIndex = func(name string) (int, error) {
					switch name {
					case "wlan2":
						return 9, nil
					case "ifb0":
						return 10, nil
					}
					return 0, syscall.ENODEV
				}
				h.resolveBin = func(name string) string { return "/sbin/" + name }
				h.runTier3Cmd = func(bin string, args []string, data []byte) error {
					if bin != "/sbin/tc" || strings.Join(args, " ") != "-batch -" {
						return errors.New("unsafe tc invocation")
					}
					calls = append(calls, strings.TrimSpace(string(data)))
					return nil
				}
			})
			for i := 0; i < 2; i++ {
				if err := applyVectorExpressOnActor(actor, dir, true, 0, 85000); err != nil {
					t.Fatal(err)
				}
				if len(calls) != tc.count || len(calls) > dpTier3MaxSubprocs {
					t.Fatalf("call %d: %v", i, calls)
				}
			}
			if tc.count == 3 {
				for i, device := range []string{"wlan2", "ifb0"} {
					if !strings.HasPrefix(calls[i], "class add dev "+device+" parent 1:1 classid 1:8010 htb ") || strings.Contains(calls[i], "\n") {
						t.Fatalf("not an isolated exclusive ADD: %v", calls)
					}
					if !strings.Contains(calls[2], "filter replace dev "+device+" ") || strings.Contains(calls[2], "class add ") {
						t.Fatalf("missing combined classifiers: %s", calls[2])
					}
				}
			}
			if tc.state == "legacy" || tc.state == "legacy-active" {
				last := calls[tc.count-1]
				if strings.Count(last, "class del ") != 2 || !strings.Contains(last, "class del dev wlan2 parent 1:1 classid 1:10") || !strings.Contains(last, "class del dev ifb0 parent 1:1 classid 1:10") {
					t.Fatal(last)
				}
			}
		})
	}
}

func TestExpressLegacyGenerationAndOrdinaryCap(t *testing.T) {
	dir := setupNativeTierTestEnv(t, "wlan2")
	rule := filepath.Join(dir, "data", "rules.json")
	writeFileT(t, rule, `{"version":1,"devices":{}}`)
	h := dpTierHooks{ifaceIndex: func(name string) (int, error) { return 9, nil }}
	sig, ok := tierSignature(h, dir, "wlan2")
	if !ok {
		t.Fatal("missing generation")
	}
	gen, err := expressGeneration(dir, "wlan2")
	if err != nil {
		t.Fatal(err)
	}
	s := expressSide{iface: "wlan2", idx: 9, root: 12500000, bg: 12500000, generation: gen}
	s.before.root = HTBClassStat{RateBps: 12500000, CeilBps: 12500000}
	s.before.def = HTBClassStat{RateBps: 1250000, CeilBps: 2500000}
	if m, l := s.plan(dir, -1, 1); len(m)+len(l) != 0 {
		t.Fatalf("no Express class may modify the existing cap: %v", l)
	}
	s.before.legacy.class.HandleRaw = 0x10010
	verify := func() error { return verifyExpressGeneration(h, dir, []expressSide{s}, sig) }
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, rule, `{"version":1,"devices":{"02:00:00:00:00:01":{"mark_id":10}}}`)
	if err := verify(); err == nil {
		t.Fatal("device took previous mark slot")
	}
	writeFileT(t, rule, `{"version":1,"devices":{}}`)
	writeFileT(t, filepath.Join(dir, "run", "tc_class_owned_wlan2.9.10"), "10")
	if err := verify(); err == nil {
		t.Fatal("device class ownership appeared")
	}
}
