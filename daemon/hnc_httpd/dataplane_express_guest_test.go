//go:build linux && hnc_kernel_vm

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 仅在专用、无外网的来宾中运行。用真实双端 HTB、mirred、fw、目录锁及读回；
// 只代替缺失的 BPF 提前打标能力，并在指定的单条请求前注入一次 EPERM。
func runExpressInterruptedGuest(t *testing.T, dir string, tc func(string) string) {
	idx, err := nlIfaceIndexByName("wlan2")
	if err != nil {
		t.Fatal(err)
	}
	ifb, err := nlIfaceIndexByName("ifb0")
	if err != nil {
		t.Fatal(err)
	}
	old := expressEarlyMarkReady
	defer func() { expressEarlyMarkReady = old }()
	expressEarlyMarkReady = func(h dpTierHooks, _ string, _ string, i, j int) bool { return h.ifbPathReady(i, j) }
	for _, tier := range []string{DataplaneTierNativeNetlink, DataplaneTierAtomicBatch} {
		t.Run("Express-"+tier, func(t *testing.T) {
			actor := NewDataplaneActor()
			defer actor.Close()
			if err := actor.Do("express_vm_tier", func(a *DataplaneActor) error {
				a.shaperSpec.upKbps = 1000000
				a.probeState = dataplaneProbeSnapshot{tier: tier, index: idx, iface: "wlan2", probedAt: time.Now(), validUntil: time.Now().Add(time.Minute), serial: a.probeSerial.Load()}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			apply := func(enable bool, bg int) error { return applyVectorExpressOnActor(actor, dir, enable, 0, bg, bg/2) }
			classes := func(i int) map[string]HTBClassStat {
				st, e := nlDumpHTBClassStats(i)
				if e != nil {
					t.Fatal(e)
				}
				return st
			}
			checkRates := func(enable bool, bg int) {
				t.Helper()
				for _, d := range []struct {
					idx, cap int
					dev      string
				}{{idx, bg, "wlan2"}, {ifb, bg / 2, "ifb0"}} {
					cs := classes(d.idx)
					def, root := cs["1:9999"], cs["1:1"]
					rate := root.CeilBps
					if enable {
						rate = kbpsToBytesPerSec(d.cap)
					}
					_, ok := cs["1:8010"]
					if rate == 0 || def.RateBps != rate || def.CeilBps != rate || ok != enable {
						t.Errorf("%s enabled=%t got 1:8010=%t default %d/%d want %d", d.dev, enable, ok, def.RateBps, def.CeilBps, rate)
					}
				}
			}
			must := func(enable bool, bg int) {
				t.Helper()
				if err := apply(enable, bg); err != nil {
					t.Fatalf("Express %t: %v", enable, err)
				}
				checkRates(enable, bg)
			}
			for _, dev := range []string{"wlan2", "ifb0"} {
				target := idx
				if dev == "ifb0" {
					target = ifb
				}
				deny := func(point string, enable bool) {
					t.Helper()
					fired, e := denyExpressGuest(tier, dev, target, point, func() error { return apply(enable, 80000) })
					if !fired || !errors.Is(e, errExpressUnverified) || actor.Status().ExpressActive {
						t.Fatalf("Express %s %s denial did not reach caller: fired=%t err=%v", dev, point, fired, e)
					}
					if _, ok := classes(target)["1:8010"]; ok && !strings.Contains(tc("filter show dev "+dev+" parent 1:"), "1:8010") {
						t.Errorf("Express %s %s left an unsigned class", dev, point)
						// 仅隔离来宾中本用例预留的槽位，保留报错并让另一端的反例继续运行。
						tc("class del dev " + dev + " parent 1:1 classid 1:8010")
					}
				}
				deny("first FW", true)
				must(true, 80000)
				deny("class removal", false)
				must(false, 0)
				must(true, 80000)
				deny("default reset", false)
				must(false, 0)
				t.Logf("Express %s first FW / class removal / default reset denial, retry and root-rate readback complete", dev)
			}
			// 变更批次和只读核验都计入诊断。计数器仅用 exec 转交真实 tc，保持参数与 stdin。
			count := expressGuestTCCount(t)
			measure := func(bg int) (uint64, uint64) {
				start, n := count(), actor.tier3Batches.Load()
				must(true, bg)
				total, writes := count()-start, actor.tier3Batches.Load()-n
				if total < writes {
					t.Fatalf("applied %d but observed only %d tc invocations", writes, total)
				}
				return writes, total - writes
			}
			fresh, rf := measure(80000)
			changed, rc := measure(64000)
			same, rs := measure(64000)
			t.Logf("Express read-only tc batches fresh=%d changed=%d same=%d", rf, rc, rs)
			if tier == DataplaneTierAtomicBatch && (rf == 0 || rc == 0 || rs == 0) || tier == DataplaneTierNativeNetlink && (rf+rc+rs != 0) {
				t.Fatal("unexpected tc verification path")
			}
			if tier == DataplaneTierAtomicBatch && (fresh < 1 || fresh > dpTier3MaxSubprocs || changed != 1 || same != 0) || tier == DataplaneTierNativeNetlink && (fresh+changed+same) != 0 {
				t.Errorf("Express unexpected tc apply batches fresh=%d changed=%d same=%d", fresh, changed, same)
			}
			t.Logf("Express tc apply batches fresh=%d changed=%d same=%d", fresh, changed, same)
			must(false, 0)
			for _, family := range []string{"ip", "all", "ipv6"} {
				tc("class add dev wlan2 parent 1:1 classid 1:8010 htb rate 250mbit ceil 1000mbit prio 0")
				tc("qdisc add dev wlan2 parent 1:8010 handle 8010: fq_codel")
				if family != "ipv6" {
					tc("filter add dev wlan2 parent 1: protocol " + family + " pref 4 handle 0x1000000/0x3000000 fw flowid 1:8010")
				}
				if family != "all" {
					tc("filter add dev wlan2 parent 1: protocol ipv6 pref 5 handle 0x1000000/0x3000000 fw flowid 1:8010")
				}
				fired, e := denyExpressGuest(tier, "wlan2", idx, "first FW", func() error { return apply(true, 80000) })
				if !fired || !errors.Is(e, errExpressUnverified) {
					t.Fatalf("Express old mask failure skipped: %t %v", fired, e)
				}
				if !strings.Contains(tc("filter show dev wlan2 parent 1:"), "1:8010") {
					t.Error("Express old mask migration lost both signatures")
					tc("class del dev wlan2 parent 1:1 classid 1:8010")
				}
				must(true, 80000)
				if fw := tc("filter show dev wlan2 parent 1:"); strings.Contains(fw, "/0x3000000") || !strings.Contains(fw, "/0x3800000") {
					t.Errorf("unexpected mask after Express retry: %s", fw)
				}
				must(false, 0)
				t.Logf("Express migrated %s legacy mask after first replacement denied", family)
			}
			for _, point := range []string{"old last FW", "old class removal"} {
				tc("class add dev wlan2 parent 1:1 classid 1:10 htb rate 20mbit ceil 1000mbit prio 0")
				tc("qdisc add dev wlan2 parent 1:10 handle 1010: fq_codel")
				tc("filter add dev wlan2 parent 1: protocol ip pref 2 handle 0x1000000/0x3000000 fw flowid 1:10")
				tc("filter add dev wlan2 parent 1: protocol ipv6 pref 4 handle 0x1000000/0x3000000 fw flowid 1:10")
				fired, e := denyExpressGuest(tier, "wlan2", idx, point, func() error { return apply(true, 80000) })
				if !fired || !errors.Is(e, errExpressUnverified) {
					t.Fatalf("Express %s skipped: %t %v", point, fired, e)
				}
				if _, ok := classes(idx)["1:10"]; ok {
					t.Fatalf("Express %s unsigned legacy class: %v", point, e)
				}
				must(true, 80000)
				must(false, 0)
				t.Logf("Express recovered verified 1:10 interruption at %s", point)
			}
		})
	}
}

func denyExpressGuest(tier, dev string, idx int, point string, apply func() error) (bool, error) {
	failed := false
	switch tier {
	case DataplaneTierNativeNetlink:
		base := nlBatchSendAckFn
		defer func() { nlBatchSendAckFn = base }()
		nlBatchSendAckFn = func(fd int, m []byte, seq uint32) error {
			kind := binary.LittleEndian.Uint16(m[4:])
			handle := binary.LittleEndian.Uint32(m[24:])
			if !failed && int(binary.LittleEndian.Uint32(m[20:])) == idx && (point == "first FW" && kind == rtnlNewTFilter && handle == v6ExpressDefaultMark ||
				point == "old last FW" && kind == rtnlDelTFilter && binary.LittleEndian.Uint32(m[32:])>>16 == uint32(v6ExpressLegacyPrioV4) ||
				point == "old class removal" && kind == rtnlDelTClass && handle == 0x10010 ||
				point == "class removal" && kind == rtnlDelTClass && handle == 0x18010 ||
				point == "default reset" && kind == rtnlNewTClass && handle == 0x19999) {
				failed = true
				return syscall.EPERM
			}
			return base(fd, m, seq)
		}
	case DataplaneTierAtomicBatch:
		h := getDPTierHooks()
		dpTierHooksMu.Lock()
		activeDPHooks.runTier3Cmd = func(bin string, args []string, stdin []byte) error {
			lines := strings.Split(string(stdin), "\n")
			for i, line := range lines {
				if !failed && strings.Contains(line, " dev "+dev+" ") && (point == "first FW" && strings.HasPrefix(line, "filter ") && !strings.HasPrefix(line, "filter del ") ||
					point == "old last FW" && strings.HasPrefix(line, "filter del ") && strings.Contains(line, " prio 2 ") ||
					point == "old class removal" && strings.HasPrefix(line, "class del ") && strings.HasSuffix(line, "classid 1:10") ||
					point == "class removal" && strings.HasPrefix(line, "class del ") && strings.Contains(line, "classid 1:8010") ||
					point == "default reset" && strings.HasPrefix(line, "class ") && strings.Contains(line, "classid 1:9999 ")) {
					if i > 0 {
						if err := h.runTier3Cmd(bin, args, []byte(strings.Join(lines[:i], "\n")+"\n")); err != nil {
							return err
						}
					}
					failed = true
					return fmt.Errorf("%s: %w", point, syscall.EPERM)
				}
			}
			return h.runTier3Cmd(bin, args, stdin)
		}
		dpTierHooksMu.Unlock()
		defer func() { dpTierHooksMu.Lock(); activeDPHooks = h; dpTierHooksMu.Unlock() }()
	}
	err := apply()
	return failed, err
}

func expressGuestTCCount(t *testing.T) func() uint64 {
	t.Helper()
	h := getDPTierHooks()
	bin := h.resolveBin("tc")
	path := filepath.Join(t.TempDir(), "counted-tc")
	count := path + ".count"
	if !filepath.IsAbs(bin) || strings.ContainsAny(bin+path, "'\n") {
		t.Fatal("unexpected guest tc path")
	}
	if err := os.WriteFile(count, nil, 0600); err != nil {
		t.Fatal(err)
	}
	wrapper := "#!/bin/sh\nprintf x >> '" + count + "' || exit 90\nexec '" + bin + "' \"$@\"\n"
	if err := os.WriteFile(path, []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	dpTierHooksMu.Lock()
	activeDPHooks.resolveBin = func(name string) string {
		if name == "tc" {
			return path
		}
		return h.resolveBin(name)
	}
	dpTierHooksMu.Unlock()
	t.Cleanup(func() { dpTierHooksMu.Lock(); activeDPHooks = h; dpTierHooksMu.Unlock() })
	return func() uint64 {
		st, e := os.Stat(count)
		if e != nil {
			t.Fatal(e)
		}
		return uint64(st.Size())
	}
}
