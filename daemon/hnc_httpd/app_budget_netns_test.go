//go:build linux && !android

package main

import (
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
			if qos {
				ts, e := BuildAppQoSSubtreeNetlinkBatch(idx, 5, ceil, ceil, mark, mask, ComputeDynamicQoSRatios(0, 0), tick)
				if e != nil {
					t.Fatal(e)
				}
				b = append(b, ts...)
			}
			if n, e := restoreOwnedSubtree(dir, "wlan5", fd, idx, 5, true, b); e != nil {
				t.Fatalf("shared=%t qos=%t sent=%d: %v\n%s", shared, qos, n, e, run("tc -d class show dev wlan5"))
			}
			cs, e := nlDumpHTBClassStatsOnSocket(fd, idx)
			if e != nil {
				t.Fatal(e)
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
		run("tc qdisc del dev wlan5 root")
	}
}
