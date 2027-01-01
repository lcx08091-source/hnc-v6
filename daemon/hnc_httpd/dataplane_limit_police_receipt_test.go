//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 串联真实动作、配置落盘和兼容脚本。仅将 tc_state 夹具的虚拟规则读成与内核相同的结构。
func TestLimitPoliceScriptReceipt(t *testing.T) {
	for _, down := range []string{"10mbit", "0"} {
		t.Run(down, func(t *testing.T) { testLimitPoliceScriptReceipt(t, down) })
	}
}

func TestLimitPoliceScriptReceiptIdentity(t *testing.T) {
	const valid = "ok limit_apply_mode=full_police limit_iface=wlan2 limit_ifindex=5 limit_ifb=6 limit_verified=1"
	for _, out := range []string{valid, strings.Replace(valid, "ifb=6", "ifb=-", 1)} {
		if p, err := readScriptLimitPath(out); err != nil || p.mode != "full_police" || p.iface != "wlan2" || p.idx != 5 || p.ifb != 6 && p.ifb != 0 {
			t.Fatalf("回执不完整 %+v %v", p, err)
		}
	}
	for _, out := range []string{
		valid + " limit_apply_mode=full", valid + "\n" + valid,
		strings.Replace(valid, "ifb=6", "ifb=5", 1),
		strings.Replace(valid, "ifindex=5", "ifindex=05", 1),
		strings.Replace(valid, "full_police", "unexpected", 1),
		strings.Replace(valid, "verified=1", "verified=0", 1),
		strings.Replace(valid, "limit_ifb=6", "", 1),
	} {
		if _, err := readScriptLimitPath(out); err == nil {
			t.Errorf("不应接受 %q", out)
		}
	}
}

func testLimitPoliceScriptReceipt(t *testing.T, down string) {
	const mac = "aa:bb:cc:00:00:05"
	const ip = "192.168.43.5"
	for _, mode := range []string{"ifb_present", "ifb_absent", "ifb_empty", "ifb_unreadable", "ifb_present_script_only", "ifb_present_dual", "bad_rate"} {
		t.Run(mode, func(t *testing.T) {
			dir := setupNativeTierTestEnv(t, "wlan2")
			t.Setenv("HNC_TEST_MODE", "1")
			t.Setenv("MODDIR", dir)
			t.Setenv("HNC_SYS_NET", filepath.Join(dir, "net"))
			t.Setenv("HNC_JSON", filepath.Join(dir, "bin", "hnc_json"))
			c := exec.Command("sh", "-ec", `
cd ../..
export HNC_REPO_ROOT="$PWD"
. ./test/lib.sh
. ./test/fixtures/tc_env.sh
HNC_TEST_DIR=$1
HNC_DIR=$1
export HNC_DIR
for x in apply_device_rule.sh tc_restore_plan.sh tc_ownership.sh json_set.sh json_set_batch.sh hnc_json json_guard.sh hnc_lock.sh hnc_constants.sh tc_manager.sh tc_rate_calc.sh hnc_capability_read.sh app_tree_ownership.sh; do
 cp "bin/$x" "$1/bin/$x"
 chmod +x "$1/bin/$x"
done
cp bin/hnc_env.sh "$1/bin/real_env.sh"
cat > "$1/bin/hnc_env.sh" <<'ENV'
export HNC_SYS_NET="$HNC_DIR/net" HNC_SKIP_PATH_HARDENING=1 HNC_TEST_MODE=1 PATH="$HNC_DIR/mock_bin:$HNC_DIR/bin:$PATH" MOCK_LOG="$HNC_DIR/mock.log" HNC_SKIP_TC_SNAPSHOT=1 HNC_SKIP_INNER_V6_SYNC=1 TC_BIN="$HNC_DIR/mock_bin/tc" IP_BIN="$HNC_DIR/mock_bin/ip"
[ "$(command -v tc)" = "$TC_BIN" ] && [ "$(command -v ip)" = "$IP_BIN" ] || exit 125
. "$HNC_DIR/bin/real_env.sh"
ENV
echo 'echo wlan2' > "$1/bin/device_detect.sh"
mock_setup
tc_state_bind "$1"
echo '{"aa:bb:cc:00:00:05":{"ip":"192.168.43.5","online":true}}' > "$1/data/devices.json"
touch "$1/tc-wlan2.no-redirect"
if [ "$2" = ifb_present_dual ]; then
 echo "2408:8000::55 dev wlan2 lladdr aa:bb:cc:00:00:05 REACHABLE" > "$1/tc-neigh6"
 echo "2408:8000::56 dev wlan2 lladdr aa:bb:cc:00:00:05 REACHABLE" >> "$1/tc-neigh6"
fi
rm "$1/run/tc_mirred_wlan2.5"
if [ "$2" = ifb_empty ] || [ "$2" = ifb_unreadable ]; then
  rm -f "$1/tc-ifb0.rate" "$1/tc-ifb0.leaf" "$1/run/tc_ifb_root_ifb0" "$1/run/tc_class_owned_ifb0.6.5"
  touch "$1/tc-ifb0.no-main"
  echo 'qdisc noqueue 0: root' > "$1/tc-ifb0.root"
fi
if [ "$2" = ifb_absent ]; then
  touch "$1/tc-ifb0.absent"
  rm -f "$1/tc-ifb0.rate" "$1/net/ifb0/ifindex" "$1/run/tc_ifb_root_ifb0" "$1/run/tc_class_owned_ifb0.6.5"
  rmdir "$1/net/ifb0"
fi
if [ "$2" = ifb_present_script_only ]; then touch "$1/run/native_dp.disabled"; fi
printf '{"schema":2,"probe_complete":true,"probe_iface":"wlan2","probe_ifindex":5,"generated_at":%s,"tc_htb":true,"tc_netem":true,"ifb_supported":true,"uplink_supported":false,"uplink_police_supported":true,"uplink_mode":"police"}\n' "$(date +%s)" > "$1/run/capabilities.json"
`, "--", dir, mode)
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("fixture %v %s", err, out)
			}
			file := func(name string) string {
				b, _ := os.ReadFile(filepath.Join(dir, name))
				return strings.TrimSpace(string(b))
			}
			k := newHNC08Kernel()
			k.idx = map[string]int{"wlan2": 5, "ifb0": 6}
			if mode == "ifb_absent" {
				delete(k.idx, "ifb0")
			}
			hnc08Install(t, k)
			if mode == "ifb_present_dual" {
				addrs := []string{"2408:8000::55", "2408:8000::56"}
				nativeCollectDevIPv6Fn = func(_, _, owner string) []string {
					if owner == mac {
						return addrs
					}
					return nil
				}
				limitV6CandidatesFn = func(_ map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
					entries := make(map[string]ipv6NeighCandidate)
					for _, ip := range addrs {
						entries[ip] = ipv6NeighCandidate{ip: net.ParseIP(ip)}
					}
					return map[string]map[string]ipv6NeighCandidate{mac: entries}, nil
				}
				k.downlinkV6[5] = addrs
			}
			nlLimitRootOwnedFn = func(_, name string, i int) bool {
				return i > 0 && k.idx[name] == i && !(name == "ifb0" && (mode == "ifb_empty" || mode == "ifb_unreadable"))
			}
			nlDumpClassesForRuleFn = func(i int) (map[string]HTBClassStat, error) {
				dev := "wlan2"
				if i == 6 {
					dev = "ifb0"
					if mode == "ifb_unreadable" {
						return nil, os.ErrPermission
					}
					if mode == "ifb_empty" {
						return map[string]HTBClassStat{}, nil
					}
				} else if i != 5 {
					return nil, fmt.Errorf("unknown dev %d", i)
				}
				r := strings.ToLower(file("tc-" + dev + ".rate"))
				if r == "" {
					return map[string]HTBClassStat{"1:1": {ClassID: "1:1", RateBps: DefaultHTBRootRateBps, CeilBps: DefaultHTBRootRateBps}}, nil
				}
				mb, err := rateToMbpsStr(r)
				if err != nil {
					return nil, err
				}
				k.put(i, 5, hnc08Bps(t, mb))
				k.put(i, 1, DefaultHTBRootRateBps)
				return k.dump(i)
			}
			nlReadIngressFiltersFn = func(i int) ([]tcIngressFilter, error) {
				s := file("tc-wlan2.ingress")
				if i != 5 {
					return nil, fmt.Errorf("unknown hook %d", i)
				}
				if s == "" {
					return nil, nil
				}
				var rows []tcIngressFilter
				for _, record := range strings.Split(s, "filter ")[1:] {
					x := tcIngressFilter{rate: 250000, police: true, drop: true, policeIndex: 10}
					if !strings.Contains(strings.ToLower(record), "police 0xa rate 2000kbit") || !strings.Contains(record, "action drop") {
						return nil, fmt.Errorf("unexpected police %q", record)
					}
					switch {
					case strings.HasPrefix(record, "protocol ip pref 305 u32 ") && strings.Contains(record, "match c0a82b05/ffffffff at 12"):
						x.protocol, x.priority, x.kind, x.source = rtnlEthPIP, 305, "u32", ip
					case strings.HasPrefix(record, "protocol ipv6 pref 5305 u32 ") && strings.Contains(record, "match 24088000/ffffffff at 8") && strings.Contains(record, "match 00000000/ffffffff at 12") && strings.Contains(record, "match 00000000/ffffffff at 16"):
						x.protocol, x.priority, x.kind = rtnlEthPIPv6, 5305, "u32"
						for _, tail := range []string{"55", "56"} {
							if strings.Contains(record, "match 000000"+tail+"/ffffffff at 20") {
								x.source = "2408:8000::" + tail
							}
						}
					case strings.HasPrefix(record, "protocol ip pref 6305 fw ") && strings.Contains(record, "handle 0x00850000/0x00ff0000"):
						x.protocol, x.priority, x.kind, x.handle, x.markMask = rtnlEthPIP, 6305, "fw", 0x00850000, 0x00ff0000
					case strings.HasPrefix(record, "protocol ipv6 pref 7305 fw ") && strings.Contains(record, "handle 0x00850000/0x00ff0000"):
						x.protocol, x.priority, x.kind, x.handle, x.markMask = rtnlEthPIPv6, 7305, "fw", 0x00850000, 0x00ff0000
					default:
						return nil, fmt.Errorf("unhandled tc state record %q", record)
					}
					rows = append(rows, x)
				}
				if mode == "bad_rate" && len(rows) > 0 {
					rows[0].rate++
				}
				return rows, nil
			}
			if supported, known := readUplinkCapability(dir); !supported || !known {
				t.Fatal("fixture police capability unavailable")
			}
			r := actionRuleSet(dir, map[string]string{"mac": mac, "rate_down": down, "rate_up": "2mbit"})

			if mode == "bad_rate" || mode == "ifb_unreadable" {
				if r.OK || r.Steps["repair"] != actionStepVerified || file("tc-wlan2.ingress") != "" {
					t.Fatalf("速率或回读错误后未同步撤销 %+v %s %s", r, file("tc-wlan2.ingress"), file("logs/tc.log"))
				}
				return
			}
			if !r.OK || r.Steps["readback"] != actionStepVerified || !strings.Contains(strings.ReplaceAll(file("data/rules.json"), " ", ""), `"up_mbps":2`) {
				t.Fatalf("脚本回执与配置不一致 %+v %s", r, file("logs/apply.log"))
			}
			if e := checkDevicePolice(dir, "wlan2", mac, ip, 5, 250000); e != nil {
				t.Fatal(e)
			}
			if _, e := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); !os.IsNotExist(e) {
				t.Fatalf("留下待恢复记录 %v", e)
			}
			r = scriptClearLimit(dir, mac)
			if !r.OK || file("tc-wlan2.ingress") != "" {
				t.Fatalf("撤销失败 %+v %s %s", r, file("tc-wlan2.ingress"), file("logs/apply.log"))
			}
		})
	}
}
