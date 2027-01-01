//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 99 为 HNC 主口，100 仅观察。只提供 99 的根类、设备类与局域网规则回读。
func TestWiFiNativeRestoreWithObservedInterfaces(t *testing.T) {
	cases := []struct {
		label, ap, extra    string
		extraDown, extraWAN bool
	}{
		{"wifi-only", "ap0", "", false, false},
		{"wired-control", "ap0", "eth0", false, false},
		{"usb-host", "ap0", "usb2", false, true},
		{"usb-inactive", "ap0", "ncm2", true, false},
		{"usb", "ap0", "usb2", false, false},
		{"ncm", "ap0", "ncm2", false, false},
		{"rndis", "ap0", "rndis1", false, false},
		{"bt", "ap0", "bt-pan1", false, false},
		{"bnep", "ap0", "bnep0", false, false},
		{"single", "wlan0", "", false, false},
		{"single-plus-usb", "wlan0", "usb2", false, false},
		{"wifi-unowned", "wlan0", "ap2", false, false},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, c.ap)
			s := &server{hncDir: dir}
			writeFileT(t, filepath.Join(dir, "data/rules.json"), `{"devices":{"aa:bb:99:09:00:01":{"mark_id":2,"ip":"192.168.43.62","limit_enabled":true,"down_mbps":12,"up_mbps":2}}}`)
			writeFileT(t, filepath.Join(dir, "data/devices.json"), `{"aa:bb:99:09:00:01":{"ip":"192.168.43.62","online":true}}`)
			writeFileT(t, filepath.Join(dir, "bin/tc_manager.sh"), "#!/bin/sh\nexit 0\n")
			newMockPoliceKernel(t)
			k := installLimitRestoreKernel(t, s)
			// 收尾夹具默认只创建 ap0，需为本次选定的真实目标提供根类。
			root := newHNC07Kernel()
			root.idx[c.ap] = 99
			delete(root.idx, "ifb0")
			root.put(99, 1, DefaultHTBRootRateBps)
			hnc07Install(t, root)
			hnc07HookArbiter(s.shaperArbiter(), root, nil)
			wanName := "rmnet_data5"
			if c.extraWAN {
				wanName = c.extra
			}
			writeFileT(t, filepath.Join(dir, "run/iface_detect.json"), fmt.Sprintf(`{"schema":1,"ts":%d,"iface":%q,"method":"tethering","ifindex":99,"authoritative":true,"wlan0_ap":%v,"ipv4":"192.168.43.1","upstream":%q,"default_route_ifaces":[%q]}`, time.Now().Unix(), c.ap, c.ap == "wlan0", wanName, wanName))
			wans, auth := v6ReadIfaceDetectDefaultWANs(dir)
			if auth != c.ap || wans[c.ap] || !wans[wanName] {
				t.Fatalf("主口身份不匹配 %s %v", auth, wans)
			}
			ins := []V6IfaceProbeInput{{Name: c.ap, Ifindex: 99, OperUp: true, Carrier: true, IPv4CIDRs: []string{"192.168.43.1/24"}}}
			if c.extra != "" {
				ins = append(ins, V6IfaceProbeInput{Name: c.extra, Ifindex: 100, OperUp: !c.extraDown, Carrier: !c.extraDown, IPv4CIDRs: []string{"192.168.42.1/24"}, IsDefaultWAN: wans[c.extra]})
			}
			idx := map[string]int{c.ap: 99}
			if c.extra != "" {
				idx[c.extra] = 100
			}
			prevResolve := nlResolveIfaceIndexFn
			t.Cleanup(func() { nlResolveIfaceIndexFn = prevResolve })
			nlResolveIfaceIndexFn = func(name string) (int, error) {
				if n, ok := idx[name]; ok {
					return n, nil
				}
				return 0, os.ErrNotExist
			}
			v6ResolveIfaceIndexFn = nlResolveIfaceIndexFn
			nlLimitRootOwnedFn = func(_ string, name string, i int) bool { return i == 99 && name == c.ap }
			newTun0Fixture(t)
			v6Tun0ForceDataplane = false
			v6CollectProbeInputsFn = func(string) []V6IfaceProbeInput { return ins }
			dpTierHooksMu.Lock()
			activeDPHooks.probeKernel = func(int) (bool, bool, bool) { return false, false, false }
			dpTierHooksMu.Unlock()
			t.Cleanup(WaitDataplaneTierRefreshIdle)
			writeFileT(t, filepath.Join(dir, "run/tc_ifindex_"+c.ap), "99")
			writeFileT(t, filepath.Join(dir, "run/tc_root_owned_"+c.ap), c.ap)
			oldName := nlOwnedIfaceName
			t.Cleanup(func() { nlOwnedIfaceName = oldName })
			nlOwnedIfaceName = func(index int) (string, error) {
				for name, i := range idx {
					if i == index {
						return name, nil
					}
				}
				return "", os.ErrNotExist
			}
			// 其他共享子网仍须在主口的局域网直通规则中。
			before := lanReadbackFixture(t, false, "fq_codel")
			before.leaves[0].ifIndex = 99
			if c.extra != "" && !c.extraWAN && !c.extraDown && c.extra != "eth0" {
				for _, p := range [][2]byte{{43, 42}, {42, 43}, {42, 42}} {
					x := before.filters[1]
					key := []byte(x.selector)
					key[6], key[22] = p[0], p[1]
					x.selector = string(key)
					x.handle += uint32(len(before.filters))
					before.filters = append(before.filters, x)
				}
			}
			installTCBatchFixtures(t, before, before)
			q, classes := nlBatchDumpQdiscsFn, nlBatchDumpClassesFn
			nlBatchDumpQdiscsFn = func(fd, i int) ([]rtnlQdiscBrief, error) {
				if i == 100 {
					return nil, nil
				}
				return q(fd, i)
			}
			nlBatchDumpClassesFn = func(fd, i int) (map[string]HTBClassStat, error) {
				if i == 100 {
					return nil, nil
				}
				return classes(fd, i)
			}
			nlBatchSendAckFn = func(int, []byte, uint32) error { return errors.New("不允许写入额外接口") }
			var snap V6MultiIfaceSnapshot
			v6ReconcileRestoreFn = func(a *server) (V6MultiIfaceSnapshot, error) {
				var err error
				snap, err = a.reconcileMultiDownstreamV6(true)
				return snap, err
			}
			req := httptest.NewRequest("POST", "/api/v6/native_subtrees", strings.NewReader(`{"action":"full_restore"}`))
			w := httptest.NewRecorder()
			s.apiV6NativeSubtreesPost(w, req)
			var reply struct {
				OK     bool
				Error  string
				Report V6NativeRestoreReport
			}
			if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
				t.Fatal(err)
			}
			_, err := os.Stat(filepath.Join(dir, "run/tc_restore_pending"))
			retry := !os.IsNotExist(err)
			t.Logf("%s authoritative=%s targets=%v HTTP=%d restored=%d writes=%d retry=%t err=%q", c.label, auth, snap.ShapeTargets, w.Code, reply.Report.DevicesRestored, len(k.upserts), retry, reply.Error)
			if !reply.OK || w.Code != 200 || retry || len(k.upserts) != 1 || reply.Report.DevicesRestored != 1 || len(snap.ShapeTargets) != 1 || snap.ShapeTargets[0] != c.ap {
				t.Fatal("应仅恢复已托管接口", w.Body.String())
			}
			if c.extra != "" && !c.extraWAN && !c.extraDown && c.extra != "eth0" && !strings.Contains(strings.Join(reply.Report.Warnings, " "), c.extra) {
				t.Fatal("缺少跳过提示", reply.Report.Warnings)
			}
		})
	}
}
