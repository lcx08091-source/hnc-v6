//go:build linux && hnc_vector_netns

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func vectorNetnsRun(t *testing.T) func(string) string {
	return func(s string) string {
		t.Helper()
		f := strings.Fields(s)
		out, err := exec.Command(f[0], f[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", s, err, out)
		}
		return string(out)
	}
}

// 只允许在完全空白、无特权用户创建的新 netns 内运行。测试自行新建热点和
// 第二个 netns 中的对端，不接触现存网卡、路由或防火墙。标记和回包均走内核。
//
//	例：HNC_HOST_NET=$(readlink /proc/self/ns/net) unshare -Urnmpf --mount-proc \
//	  sh -c 'mount -t sysfs -o ro sysfs /sys && go test -count=1 -tags hnc_vector_netns -run ^TestVectorSharedNetns$ .'
func TestVectorSharedNetns(t *testing.T) {
	host := os.Getenv("HNC_HOST_NET")
	inner, err := os.Readlink("/proc/self/ns/net")
	if err != nil || inner == "" || !strings.HasPrefix(host, "net:[") || host == inner {
		t.Fatal("需要独立的 Linux 网络命名空间")
	}
	uid, err := os.ReadFile("/proc/self/uid_map")
	id := strings.Fields(string(uid))
	if err != nil || len(id) != 3 || id[0] != "0" || id[1] == "0" || id[2] != "1" {
		t.Fatal("需要普通用户的单 UID 私有命名空间")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("测试启动前只允许存在 lo")
	}
	t.Setenv("LC_ALL", "C")
	run := vectorNetnsRun(t)
	peer := exec.Command("unshare", "--net", "sleep", "60")
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Process.Kill(); _ = peer.Wait() }()
	pid := strconv.Itoa(peer.Process.Pid)
	until := time.Now().Add(2 * time.Second)
	for {
		ns, e := os.Readlink("/proc/" + pid + "/ns/net")
		if e == nil && ns != "" && ns != host && ns != inner {
			t.Logf("controller=%s peer=%s", inner, ns)
			break
		}
		if time.Now().After(until) {
			t.Fatal("未建立独立对端")
		}
		time.Sleep(10 * time.Millisecond)
	}
	run("ip link add wlan2 type veth peer name vepeer netns " + pid)
	run("ip link set wlan2 up")
	run("nsenter -n -t " + pid + " ip link set lo up")
	run("nsenter -n -t " + pid + " ip link set vepeer up")
	run("ip addr add 192.168.43.1/24 dev wlan2")
	run("ip -6 addr add fd00:484e:43::1/64 dev wlan2 nodad")
	run("nsenter -n -t " + pid + " ip addr add 192.168.43.5/24 dev vepeer")
	run("nsenter -n -t " + pid + " ip -6 addr add fd00:484e:43::5/64 dev vepeer nodad")
	idx, err := nlIfaceIndexByName("wlan2")
	if err != nil {
		t.Fatal(err)
	}
	for _, tier := range []string{DataplaneTierNativeNetlink, DataplaneTierAtomicBatch, "shell"} {
		if !t.Run(tier, func(t *testing.T) {
			run := vectorNetnsRun(t)
			dir := t.TempDir()
			if err := os.CopyFS(filepath.Join(dir, "bin"), os.DirFS("../../bin")); err != nil {
				t.Fatal(err)
			}
			for _, sub := range []string{"data", "run", "logs"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HNC_DIR", dir)
			t.Setenv("HNC_SKIP_TC_SNAPSHOT", "1")
			writeFileT(t, filepath.Join(dir, "run/hnc_state"), "ACTIVE:wlan2\n")
			writeFileT(t, filepath.Join(dir, "run/tc_root_owned_wlan2"), "wlan2\n")
			writeFileT(t, filepath.Join(dir, "run/tc_ifindex_wlan2"), strconv.Itoa(idx)+"\n")
			writeFileT(t, filepath.Join(dir, "data/rules.json"), "{\"devices\":{}}\n")
			run("tc qdisc add dev wlan2 root handle 1: htb default 9999")
			run("tc class add dev wlan2 parent 1: classid 1:1 htb rate 1Gbit ceil 1Gbit")
			run("tc class add dev wlan2 parent 1:1 classid 1:9999 htb rate 1Gbit ceil 1Gbit")
			run("tc qdisc add dev wlan2 parent 1:9999 handle 9999: fq_codel")
			defer run("tc qdisc del dev wlan2 root")
			actor := NewDataplaneActor()
			defer actor.Close()
			if tier == DataplaneTierAtomicBatch {
				if err := actor.Do("choose_tc", func(a *DataplaneActor) error {
					a.probeState = dataplaneProbeSnapshot{tier: tier, index: idx, iface: "wlan2", probedAt: time.Now(), validUntil: time.Now().Add(time.Minute), serial: a.probeSerial.Load()}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			dump := func() map[string]HTBClassStat {
				t.Helper()
				cs, e := nlDumpHTBClassStats(idx)
				if e != nil {
					t.Fatal(e)
				}
				return cs
			}
			check := func(id string, rate, ceil uint64, prio uint32) {
				t.Helper()
				c, ok := dump()[id]
				if !ok || c.RateBps != rate || c.CeilBps != ceil || c.Prio != prio {
					t.Fatalf("%s want rate=%d ceil=%d prio=%d got %s", id, rate, ceil, prio, run("tc class show dev wlan2"))
				}
			}
			checkClear := func() {
				t.Helper()
				cs := dump()
				if cs["1:8010"].HandleRaw != 0 || cs["1:9990"].HandleRaw != 0 || strings.TrimSpace(run("tc filter show dev wlan2 parent 1:")) != "" {
					t.Fatalf("专属类或过滤器残留: %v", cs)
				}
			}
			ping := func(id string, mark uint32) {
				t.Helper()
				for _, dest := range []string{"192.168.43.5", "fd00:484e:43::5"} {
					before := dump()[id].SentBytes
					out := run(fmt.Sprintf("ping -n -m %d -c 2 -s 240 -i 0.02 -W 1 %s", mark, dest))
					after := dump()[id].SentBytes
					if !strings.Contains(out, "2 received") || after < before+480 {
						t.Fatalf("%s kernel counter %d -> %d, ping %s", id, before, after, out)
					}
					t.Logf("%s dst=%s packets=2/2 bytes=%d", id, dest, after-before)
				}
			}
			express := func(enable bool, bg int) {
				t.Helper()
				if tier == "shell" {
					mode, expected, status := "off", 0, "off"
					if enable {
						mode, expected, status = "on", 8, "down_only"
					}
					cmd := exec.Command("sh", filepath.Join(dir, "bin/tc_manager.sh"), "vector_express", "wlan2", mode, "85")
					out, err := cmd.CombinedOutput()
					if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != expected || !strings.Contains(string(out), "VECTOR_APPLY_MODE="+status+"\nVECTOR_VERIFY=verified") {
						t.Fatalf("shell %s: %s %v", mode, out, err)
					}
					return
				}
				err := applyVectorExpressOnActor(actor, dir, enable, 0, bg, 0)
				if enable && !errors.Is(err, errExpressDownOnly) || !enable && err != nil {
					t.Fatalf("express %v: %v", enable, err)
				}
			}
			leash := func(kbps int) {
				t.Helper()
				if err := applyUpdateLeashOnActor(actor, dir, 0, kbps); err != nil {
					t.Fatal(err)
				}
			}
			global := func(kbps int) {
				t.Helper()
				if tier == "shell" {
					args, ack := []string{"global_shaper", "wlan2", "off"}, "GLOBAL_SHAPER=off"
					if kbps != 0 {
						rate := strconv.Itoa(kbps) + "kbit"
						args, ack = []string{"global_shaper_tune", "wlan2", rate, "0"}, "GLOBAL_SHAPER=on down="+rate+" up=0"
					}
					cmd := exec.Command("sh", append([]string{filepath.Join(dir, "bin/tc_manager.sh")}, args...)...)
					out, err := cmd.CombinedOutput()
					if err != nil || !strings.Contains(string(out), ack) {
						t.Fatalf("global %d: %s %v\n%s", kbps, out, err, run("tc class show dev wlan2"))
					}
					return
				}
				var err error
				if kbps != 0 {
					err = tuneGlobalShaperOnActor(actor, dir, kbps, 0)
				} else {
					err = resetGlobalShaperOnActor(actor, dir)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, kbps := range []int{1000, 10000} {
				global(kbps)
				root, bg := kbpsToBytesPerSec(kbps), kbpsToBytesPerSec(kbps*85/100)
				check("1:9999", htbSharedRate, DefaultHTBRootRateBps, 3)
				express(true, kbps*85/100)
				leash(1500)
				express(true, kbps*85/100)
				leash(1500)
				check("1:1", root, root, 0)
				check("1:8010", htbSharedRate, root, 0)
				check("1:9999", htbSharedRate, bg, 7)
				check("1:9990", htbSharedRate, kbpsToBytesPerSec(1500), 7)
				t.Logf("global=%d kbit\n%s", kbps, run("tc class show dev wlan2"))
				ping("1:8010", v6ExpressDefaultMark)
				ping("1:9990", v6LeashDefaultMark)
				ping("1:9999", 0)
				express(false, 0)
				check("1:9999", htbSharedRate, DefaultHTBRootRateBps, 3)
				check("1:9990", htbSharedRate, kbpsToBytesPerSec(1500), 7)
				leash(-1)
				checkClear()
				global(0)
				check("1:9999", DefaultHTBRootRateBps, DefaultHTBRootRateBps, 0)
			}
			// 反向顺序。先开两种专用队列，再开总控、改档、撤总控。
			// 根事务只能改保底。根变更回调同步护航比例之后再核对上限。
			const free = DefaultHTBRootRateBps
			freeBG, update := kbpsToBytesPerSec(850000), kbpsToBytesPerSec(1500)
			express(true, 850000)
			leash(1500)
			check("1:8010", free/4, free, 0)
			check("1:9999", freeBG, freeBG, 7)
			check("1:9990", update, update, 7)
			prevRoot, prevBg := free, freeBG
			for _, kbps := range []int{1000000, 1000, 10000} {
				global(kbps)
				check("1:8010", htbSharedRate, prevRoot, 0)
				check("1:9999", htbSharedRate, prevBg, 7)
				check("1:9990", htbSharedRate, update, 7)
				express(true, kbps*85/100)
				prevRoot, prevBg = kbpsToBytesPerSec(kbps), kbpsToBytesPerSec(kbps*85/100)
				check("1:1", prevRoot, prevRoot, 0)
				check("1:8010", htbSharedRate, prevRoot, 0)
				check("1:9999", htbSharedRate, prevBg, 7)
				ping("1:8010", v6ExpressDefaultMark)
				ping("1:9990", v6LeashDefaultMark)
				ping("1:9999", 0)
			}
			global(0)
			check("1:8010", prevRoot, prevRoot, 0)
			check("1:9999", prevBg, prevBg, 7)
			check("1:9990", update, update, 7)
			express(true, 850000)
			check("1:8010", free/4, free, 0)
			check("1:9999", freeBG, freeBG, 7)
			express(false, 0)
			leash(-1)
			check("1:9999", free, free, 0)
			checkClear()

			if tier == DataplaneTierNativeNetlink {
				// 实际经过自适应关闭动作与仲裁器回调。只消费第一条重放，
				// 不允许下一轮巡检修正后才断言背景池已回到原比例。
				s := expressRateServer(t, dir)
				e := s.v6State().express
				if _, err := s.shaperArbiter().UpdateAutorate(time.Now(), "wlan2", true, 10, 0, true); err != nil {
					t.Fatal(err)
				}
				applyPending := func() {
					t.Helper()
					job := takeExpressRateJob(t, e)
					mode, err := e.applyExpressTC(dir, job)
					if mode != "down_only" || !errors.Is(err, errExpressDownOnly) {
						t.Fatalf("护航下行模式 %q: %v", mode, err)
					}
					t.Logf("护航首条任务 %d/%d kbit\n%s", job.bgCeilKbps, job.upBgCeilKbps, run("tc class show dev wlan2"))
				}
				e.Step(time.Now(), expressSignal620())
				applyPending()
				check("1:9999", htbSharedRate, kbpsToBytesPerSec(8500), 7)
				resp := actionAutorateSet(s, map[string]string{"autorate_enabled": "false"})
				if !resp.OK || resp.Status != actionStatusVerified || s.autorate.Snapshot().Enabled {
					t.Fatalf("关自适应未通过核验 %+v", resp)
				}
				applyPending()
				check("1:1", free, free, 0)
				check("1:8010", free/4, free, 0)
				check("1:9999", freeBG, freeBG, 7)
				e.Step(time.Now().Add(time.Second), nil)
				after := takeExpressRateJob(t, e)
				if after.bgCeilKbps != 850000 || after.upBgCeilKbps != 0 {
					t.Fatalf("关闭后正常巡检未恢复默认值 %d/%d", after.bgCeilKbps, after.upBgCeilKbps)
				}
				ping("1:9999", 0)
				express(false, 0)
				checkClear()
			}

			// 同编号的外部带宽分配必须原样保留，两个专属类都不能创建。
			run("tc class change dev wlan2 parent 1:1 classid 1:9999 htb rate 5Mbit ceil 1Gbit prio 3")
			if tier == "shell" {
				cmd := exec.Command("sh", filepath.Join(dir, "bin/tc_manager.sh"), "vector_express", "wlan2", "on", "85")
				out, err := cmd.CombinedOutput()
				if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 14 || strings.Contains(string(out), "VECTOR_VERIFY=verified") {
					t.Fatalf("shell 未拒绝外部背景类: %s %v", out, err)
				}
			} else if err := applyVectorExpressOnActor(actor, dir, true, 0, 850000, 0); err == nil || errors.Is(err, errExpressDownOnly) {
				t.Fatal("护航未拒绝外部背景类")
			}
			if err := applyUpdateLeashOnActor(actor, dir, 0, 1500); err == nil {
				t.Fatal("细流未拒绝外部背景类")
			}
			check("1:9999", kbpsToBytesPerSec(5000), free, 3)
			checkClear()
			if tier == DataplaneTierNativeNetlink && actor.tier3Batches.Load() != 0 || tier == DataplaneTierAtomicBatch && actor.tier3Batches.Load() == 0 {
				t.Fatalf("%s tc batches=%d", tier, actor.tier3Batches.Load())
			}
		}) {
			return
		}
	}
}
