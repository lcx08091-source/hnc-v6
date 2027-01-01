//go:build linux && !android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 外层隔离器通过 HNC_APP_BUDGET_NETNS=1 显式启用。
// 在全新 netns 内用真实 HTB、fw、u32 和 fq_codel，禁止复用宿主设备。
func TestAppRestoreNetns650(t *testing.T) {
	if os.Getenv("HNC_APP_BUDGET_NETNS") != "1" {
		t.Skip("requires a fresh isolated network namespace")
	}
	host := os.Getenv("HNC_HOST_NET")
	here, err := os.Readlink("/proc/self/ns/net")
	if host == "" || err != nil || here == host || os.Geteuid() != 0 {
		t.Fatal("refusing non-isolated netns")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatalf("expected only lo: %v: %v", ifaces, err)
	}
	run := func(command string) string {
		t.Helper()
		args := strings.Fields(command)
		output, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %s %v", command, output, err)
		}
		return string(output)
	}
	run("ip link add wlan5 type dummy")
	defer run("ip link del wlan5")
	run("ip link set wlan5 up")
	dev, err := net.InterfaceByName("wlan5")
	if err != nil {
		t.Fatal(err)
	}
	idx := dev.Index
	dir := setupNativeTierTestEnv(t, "wlan5")
	for k, v := range map[string]string{
		"tc_root_owned_wlan5":                         "wlan5",
		"tc_ifindex_wlan5":                            strconv.Itoa(idx),
		fmt.Sprintf("tc_class_owned_wlan5.%d.5", idx): "5",
	} {
		if err := os.WriteFile(filepath.Join(dir, "run", k), []byte(v+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer closeRTNetlinkSocket(fd)
	mark, mask := readDeviceMarkSpec(dir, 5)
	tick := readPschedTickInUsec()
	const ceil = uint64(625000) // 5 Mbit/s
	const mac = "02:11:22:33:44:05"
	apps := []V6AppLimitSlotAssignment{{Slot: 1, Mid: 5, MAC: mac, AppID: "douyin", ClassMinor: 0x9001, CeilBps: 1000000}, {Slot: 2, Mid: 5, MAC: mac, AppID: "bilibili", ClassMinor: 0x9002, CeilBps: 125000}}
	for _, qos := range []bool{false, true} {
		run("tc qdisc replace dev wlan5 root handle 1: htb default 9999")
		run("tc class add dev wlan5 parent 1: classid 1:1 htb rate 1000Mbit ceil 1000Mbit")
		run("tc class add dev wlan5 parent 1:1 classid 1:9999 htb rate 1Gbit ceil 1Gbit burst 200k cburst 200k quantum 60000")
		run("tc class add dev wlan5 parent 1:1 classid 1:5 htb rate 5Mbit ceil 5Mbit burst 16k cburst 16k quantum 50000")
		run("tc filter add dev wlan5 parent 1: protocol all pref 1 handle 0x850000/0xff0000 fw flowid 1:5")
		for _, shared := range []bool{false, true, true, false} {
			if shared {
				run("tc class change dev wlan5 parent 1: classid 1:1 htb rate 2Mbit ceil 2Mbit")
				run("tc class change dev wlan5 parent 1:1 classid 1:9999 htb rate 512bit ceil 1Gbit burst 1600b cburst 200k quantum 60000")
				run("tc class change dev wlan5 parent 1:1 classid 1:5 htb rate 512bit ceil 5Mbit burst 1600b cburst 16k quantum 50000")
			} else {
				run("tc class change dev wlan5 parent 1: classid 1:1 htb rate 1Gbit ceil 1Gbit")
				run("tc class change dev wlan5 parent 1:1 classid 1:9999 htb rate 1Gbit ceil 1Gbit burst 200k cburst 200k quantum 60000")
				run("tc class change dev wlan5 parent 1:1 classid 1:5 htb rate 5Mbit ceil 5Mbit burst 16k cburst 16k quantum 50000")
			}
			b, err := BuildAppLimitSubtreeNetlinkBatch(idx, 5, ceil, ceil, mark, mask, apps, qos, tick)
			if err != nil {
				t.Fatal(err)
			}
			ratios := ComputeDynamicQoSRatios(23.5, 0)
			if qos {
				ts, e := BuildAppQoSSubtreeNetlinkBatch(idx, 5, ceil, ceil, mark, mask, ratios, tick)
				if e != nil {
					t.Fatal(e)
				}
				b = append(b, ts...)
			}
			if n, e := restoreOwnedSubtree(dir, "wlan5", fd, idx, 5, true, b, ratios); e != nil {
				t.Fatalf("shared=%t qos=%t sent=%d: %v\n%s", shared, qos, n, e, run("tc -d class show dev wlan5"))
			}
			cs, e := nlDumpHTBClassStatsOnSocket(fd, idx)
			if e != nil {
				t.Fatal(e)
			}
			if qos {
				_, rest, e := appBudget(cs["1:5"].RateBps, ceil, shared, []uint64{ceil, 125000})
				if e != nil {
					t.Fatal(e)
				}
				tiers, e := appTierBudget(rest, ratios)
				if e != nil {
					t.Fatal(e)
				}
				for i, key := range []string{"1:a015", "1:a016", "1:a017"} {
					if got := cs[key].RateBps; got != tiers[i] {
						t.Fatalf("shared=%t %s=%d want %d", shared, key, got, tiers[i])
					}
				}
			}
			var sum uint64
			var count int
			for _, c := range cs {
				if c.ParentRaw == 0x10005 {
					count++
					sum += c.RateBps
					if c.RateBps == 0 || c.RateBps > c.CeilBps || c.CeilBps > ceil || c.Buffer == 0 || c.CBuffer == 0 {
						t.Fatalf("invalid child: %+v", c)
					}
				}
			}
			t.Logf("shared=%v qos=%v app1=%d/%d app2=%d/%d total=%d bit/s", shared, qos, cs["1:9001"].RateBps*8, cs["1:9001"].CeilBps*8, cs["1:9002"].RateBps*8, cs["1:9002"].CeilBps*8, sum*8)
			if (qos && count != 5) || (!qos && count != 3) || cs["1:9001"].CeilBps != ceil || cs["1:9002"].CeilBps != 125000 ||
				(shared && sum != htbSharedRate+2*appSlotReserve) || (!shared && sum > ceil) {
				t.Fatalf("invalid total or ceiling\n%s", run("tc -d class show dev wlan5"))
			}
			if plan, e := planHTBAppBudget(dir, fd, idx, cs, shared, tick); e != nil || len(plan) > 0 {
				t.Fatalf("not idempotent %v %v", plan, e)
			}
		}
		targets := appTargets{{name: "wlan5", index: idx}}
		def := map[uint16]uint16{}
		if !qos {
			def[0x9e05] = 5
		}
		if e := targets.finish(dir, true, apps, def, nil); e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(filepath.Join(dir, "run", appSlotFile))
		want := fmt.Sprintf("wlan5 %d\nwlan5 %d 5 %s douyin 1 8000\nwlan5 %d 5 %s bilibili 2 1000\n", idx, idx, mac, idx, mac)
		if e != nil || string(b) != want {
			t.Fatalf("published slots %q: %v", b, e)
		}
		// 与首台设备共用同一个根。逐父类核实时，不得读到同优先级下另一台的默认目标。
		run("tc class add dev wlan5 parent 1:1 classid 1:6 htb rate 5Mbit ceil 5Mbit")
		run("tc filter add dev wlan5 parent 1: protocol all pref 1 handle 0x860000/0xff0000 fw flowid 1:6")
		if err := os.WriteFile(classProofPath(dir, "wlan5", idx, 6), []byte("6\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for pass := 0; pass < 2; pass++ {
			for _, mid := range []int{6, 5} {
				m, mask := readDeviceMarkSpec(dir, mid)
				active := apps
				if mid == 6 {
					active = []V6AppLimitSlotAssignment{{Slot: 3, Mid: 6, MAC: "02:11:22:33:44:06", AppID: "douyin", ClassMinor: 0x9003, CeilBps: 125000}}
				}
				batch, err := BuildAppLimitSubtreeNetlinkBatch(idx, mid, ceil, ceil, m, mask, active, qos, tick)
				if err != nil {
					t.Fatal(err)
				}
				ratio := ComputeDynamicQoSRatios(35, 0)
				if qos {
					ts, err := BuildAppQoSSubtreeNetlinkBatch(idx, mid, ceil, ceil, m, mask, ratio, tick)
					if err != nil {
						t.Fatal(err)
					}
					batch = append(batch, ts...)
				}
				if pass == 0 && mid == 6 {
					// 拒绝首次建类。没有默认子类时不得先挂普通应用槽，也不能留下无主预装项。
					failed := errors.New("拒绝默认类")
					original := nlBatchSendAckFn
					nlBatchSendAckFn = func(sock int, msg []byte, seq uint32) error {
						if binary.LittleEndian.Uint16(msg[4:]) == rtnlNewTClass {
							if !appDefaultMinor(mid, uint16(binary.LittleEndian.Uint32(msg[24:]))) {
								return errors.New("在默认分类前建了应用槽")
							}
							return failed
						}
						return original(sock, msg, seq)
					}
					n, e := restoreOwnedSubtree(dir, "wlan5", fd, idx, mid, true, batch, ratio)
					nlBatchSendAckFn = original
					if !errors.Is(e, failed) || n != 1 {
						t.Fatalf("缺失默认保护 %d %v", n, e)
					}
					seen, e := nlReadTCFilters(fd, idx, 0x10006)
					if e != nil {
						t.Fatal(e)
					}
					for _, f := range seen {
						if !f.hash {
							t.Fatalf("残留预装过滤器 %+v", f)
						}
					}
					// 默认路径已就绪时，普通槽或三档的分类器写入失败也必须能重放。
					failed = errors.New("拒绝应用分类")
					reject := uint32(3 << 26)
					if qos {
						reject = v6AppQoSTier1Mark
					}
					def := "1:9e06"
					if qos {
						def = "1:a01a"
					}
					for _, ack := range []error{failed, nil} {
						nlBatchSendAckFn = func(sock int, msg []byte, seq uint32) error {
							if binary.LittleEndian.Uint16(msg[4:]) == rtnlNewTFilter && binary.LittleEndian.Uint32(msg[24:]) == reject {
								return ack
							}
							return original(sock, msg, seq)
						}
						_, e = restoreOwnedSubtree(dir, "wlan5", fd, idx, mid, true, batch, ratio)
						nlBatchSendAckFn = original
						if e == nil || (ack != nil && !errors.Is(e, failed)) {
							t.Fatalf("未报告应用分类失败，回执 %v，结果 %v", ack, e)
						}
						if !strings.Contains(run("tc filter show dev wlan5 parent 1:6"), "flowid "+def) {
							t.Fatal("应用分类失败后默认路径消失")
						}
					}
				}
				if pass == 1 && mid == 6 {
					if qos {
						// 旧 all/2 可在 IPv6 的应用限速 3 之前截走数据，迁移时须先补 5 再退 2。
						run("tc filter del dev wlan5 parent 1:6 protocol all pref 1")
						run("tc filter add dev wlan5 parent 1:6 protocol ip pref 1 handle 0x0c000000/0xfc000000 fw flowid 1:9003")
						run("tc filter add dev wlan5 parent 1:6 protocol ipv6 pref 3 handle 0x0c000000/0xfc000000 fw flowid 1:9003")
						run("tc filter del dev wlan5 parent 1:6 protocol all pref 5")
						run("tc filter add dev wlan5 parent 1:6 protocol all pref 2 handle 0x01000000/0x03000000 fw flowid 1:a019")
						run("tc filter add dev wlan5 parent 1:6 protocol all pref 2 handle 0x03000000/0x03000000 fw flowid 1:a01b")
						original := nlBatchSendAckFn
						nlBatchSendAckFn = func(sock int, msg []byte, seq uint32) error {
							if binary.LittleEndian.Uint16(msg[4:]) == rtnlNewTFilter && binary.LittleEndian.Uint32(msg[24:]) == v6AppQoSTier1Mark {
								return nil
							}
							return original(sock, msg, seq)
						}
						_, e := restoreOwnedSubtree(dir, "wlan5", fd, idx, mid, true, batch, ratio)
						nlBatchSendAckFn = original
						if e == nil || !strings.Contains(run("tc filter show dev wlan5 parent 1:6"), "pref 2 ") {
							t.Fatal("新优先级未生效就撤销旧档或误报成功")
						}
					} else {
						// 兼容脚本在只有 IPv4 时安装的默认分类器，双栈恢复后应只补 IPv6。
						run("tc filter del dev wlan5 parent 1:6 protocol all pref 1024")
						run("tc filter add dev wlan5 parent 1:6 protocol ip pref 1024 u32 match u32 0 0 flowid 1:9e06")
					}
				}
				if _, err := restoreOwnedSubtree(dir, "wlan5", fd, idx, mid, true, batch, ratio); err != nil {
					t.Fatalf("mid=%d pass=%d: %v", mid, pass, err)
				}
				if pass == 1 && mid == 6 {
					fs := run("tc filter show dev wlan5 parent 1:6")
					if !qos && (strings.Count(fs, "flowid 1:9e06") != 2 || !strings.Contains(fs, "ipv6 pref 1025 ")) {
						t.Errorf("单栈转双栈重复或漏装默认分类器\n%s", fs)
					}
					if qos && (strings.Contains(fs, "pref 2 ") || !strings.Contains(fs, "ipv6 pref 3 ") || !strings.Contains(fs, "all pref 5 ")) {
						t.Errorf("旧优先级迁移失败\n%s", fs)
					}
				}
			}
		}
		defID := uint32(0x19e05)
		if qos {
			defID = 0x1a016
			run("tc filter del dev wlan5 parent 1:5 protocol all pref 1022")
			run("tc filter add dev wlan5 parent 1:5 protocol all pref 1022 matchall classid 1:a016")
		}
		for _, reject := range []uint32{0x19001, 0x19002, defID} {
			failed := errors.New("拒绝删除应用类")
			original := nlBatchSendAckFn
			nlBatchSendAckFn = func(sock int, msg []byte, seq uint32) error {
				kind, h := binary.LittleEndian.Uint16(msg[4:]), binary.LittleEndian.Uint32(msg[24:])
				if reject == 0x19002 && kind == rtnlDelTFilter && h == 2<<26 {
					// 已实际解绑，只有回执丢失。
					if err := original(sock, msg, seq); err != nil {
						return err
					}
					return failed
				}
				if reject != 0x19002 && kind == rtnlDelTClass && h == reject {
					return failed
				}
				return original(sock, msg, seq)
			}
			_, e = cleanupOwnedHTB(dir, "wlan5", fd, idx, false, map[uint16]bool{5: true, 6: true}, nil)
			nlBatchSendAckFn = original
			if !errors.Is(e, failed) {
				t.Fatalf("未报告清理失败 %v", e)
			}
			fs, e := nlReadTCFilters(fd, idx, 0x10005)
			var bound int
			for _, f := range fs {
				if matchesAppChild(5, uint16(reject), f) {
					bound++
				}
			}
			if e != nil || bound != 1 {
				t.Fatalf("清理失败后 %x 绑定数 %d，错误 %v / %v", reject, bound, e, fs)
			}
		}
		for pass := 0; pass < 2; pass++ {
			n, err := cleanupOwnedHTB(dir, "wlan5", fd, idx, false, map[uint16]bool{5: true, 6: true}, nil)
			if err != nil || (n > 0) != (pass == 0) {
				t.Fatalf("清理 %d, 写入 %d 条, %v", pass, n, err)
			}
		}
		run("tc qdisc del dev wlan5 root")
	}
}
