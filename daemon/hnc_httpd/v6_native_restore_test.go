//go:build linux || android

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 同一棵树先恢复成功，再让一台设备写入失败，最后原地重试。
// 只有核验过的设备可以发布 IPv6 快照、重放叶子和计入回执。
func TestNativeFullRestoreDeviceIsolation(t *testing.T) {
	const a, b = "aa:bb:cc:dd:ee:11", "aa:bb:cc:dd:ee:12"
	s, k, _ := nativeCapacityTestEnv(t)
	dir := s.hncDir
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"global_shaper_enabled":true,"global_shaper_down":"50","devices":{
		"`+b+`":{"mark_id":3,"sqm_enabled":true},
		"`+a+`":{"mark_id":2,"delay_enabled":true,"jitter_ms":5}}}`)
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{
		"`+a+`":{"ip":"192.168.43.21","online":true,"iface":"ap0"},
		"`+b+`":{"ip":"192.168.43.22","online":true,"iface":"ap0"}}`)
	writeStub(t, dir, "hnc_ipc", "#!/bin/sh\nexit 0\n")
	writeStub(t, dir, "tc_manager.sh", `
read -r pid op epoch < "$HNC_DIR/run/tc_action.lock/owner" || exit 14
[ "$op" = "$1" ] && [ "$pid" = "$HNC_TC_LOCK_HELD" ] || exit 14
[ -s "$HNC_DIR/run/v6/$HNC_CLIENT_MAC" ] || exit 14
echo "$1 $3" >> "$HNC_DIR/run/calls.log"
case "$1" in
  set_delay) echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified ;;
  set_sqm) echo SQM_APPLY_MODE=on; echo SQM_QDISC=cake; echo SQM_QDISC_UP=cake ;;
  *) exit 14 ;;
esac
`)
	v6DumpIPv6NeighborsFn = func(map[int]bool) (map[string][]net.IP, error) {
		return map[string][]net.IP{a: {net.ParseIP("fd00::1")}, b: {net.ParseIP("fd00::2")}}, nil
	}
	writeErr := errors.New("device class failed")
	arb := s.shaperArbiter()
	apply := arb.applyHook
	t.Cleanup(func() { arb.applyHook = apply })
	dump := v6DumpHTBClassStatsOnSockFn
	for _, fail := range []bool{false, true, false} {
		writeFileT(t, filepath.Join(dir, "run", "calls.log"), "")
		var events []string
		var synced []int
		k.upsertHook = func(_ int, c hnc08Call) error {
			events = append(events, fmt.Sprintf("write-%x", c.Minor))
			if fail && c.Minor == 2 {
				return writeErr
			}
			return nil
		}
		v6DumpHTBClassStatsOnSockFn = func(fd, idx int) (map[string]HTBClassStat, error) {
			events = append(events, "read")
			return dump(fd, idx)
		}
		v6SyncOwnedDeviceFn = func(_ string, _, _, mid int, ips []net.IP, _ bool) (int, error) {
			synced = append(synced, mid)
			events = append(events, "sync")
			return len(ips), nil
		}
		arb.applyHook = func(iface string, active bool, down, up int, prev bool) error {
			if _, err := os.Stat(filepath.Join(dir, "run", "tc_action.lock")); !os.IsNotExist(err) {
				t.Errorf("重放根速率时仍持有 TC 锁 %v", err)
			}
			events = append(events, aqCalls(t, dir), "root")
			return apply(iface, active, down, up, prev)
		}
		rep, err := s.NativeFullRestoreV6()
		want, count := []string{"write-2", "write-3", "read", "sync", "sync", "set_delay 2\nset_sqm 3\n", "root"}, 2
		if fail {
			want, count = []string{"write-2", "write-3", "read", "sync", "set_sqm 3\n", "root"}, 1
			if !errors.Is(err, writeErr) || !strings.Contains(err.Error(), a) || !reflect.DeepEqual(synced, []int{3}) {
				t.Fatalf("错误归属或同步对象不符 %v %v", err, synced)
			}
		}
		if (err != nil) != fail || rep.Complete == fail || !rep.FirewallUpdated || rep.IPv6AddrsSynced != count ||
			rep.DevicesRestored != count || !reflect.DeepEqual(events, want) {
			t.Fatalf("fail=%v, events=%q, report=%+v, err=%v", fail, events, rep, err)
		}
		body, readErr := os.ReadFile(filepath.Join(dir, "run", "v6_native_restore.json"))
		var saved V6NativeRestoreReport
		if readErr != nil || json.Unmarshal(body, &saved) != nil || !reflect.DeepEqual(saved, rep) {
			t.Fatalf("落盘回执不符 %s %v %+v", body, readErr, rep)
		}
	}
}

// VPN 和旧接口回收各有自己的处理入口。弱网仅恢复下行时，也不应派发整树重试。
func TestNativeFullRestorePartialReceipts(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:11"
	s, _, _ := nativeCapacityTestEnv(t)
	dir := s.hncDir
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"`+mac+`":{"mark_id":2,"delay_enabled":true,"jitter_ms":5,"sqm_enabled":true}}}`)
	writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"`+mac+`":{"ip":"192.168.43.21","online":true,"iface":"ap0"}}`)
	writeFileT(t, filepath.Join(dir, "run", appTargetFile), "wlan3 103 active\n")
	writeStub(t, dir, "hnc_ipc", "#!/bin/sh\nexit 0\n")
	writeStub(t, dir, "tc_manager.sh", `
[ "$1" = set_delay ] || exit 14
echo DELAY_APPLY_MODE=egress_only
echo DELAY_VERIFY=verified
`)
	resolve, reconcile := v6ResolveIfaceIndexFn, v6ReconcileRestoreFn
	v6ResolveIfaceIndexFn = func(name string) (int, error) {
		if name == "wlan3" {
			return 103, nil
		}
		return resolve(name)
	}
	vpn := errors.Join(errTun0Partial, errors.New("VPN unavailable"))
	v6ReconcileRestoreFn = func(s *server) (V6MultiIfaceSnapshot, error) {
		snap, err := reconcile(s)
		return snap, errors.Join(err, vpn)
	}
	rep, err := s.NativeFullRestoreV6()
	queue := fmt.Sprintf("设备队列未完整恢复 (%s): %v", mac, errDelayReplayDownOnly)
	want := strings.Join([]string{queue, errAppTargetsRetiring.Error(), vpn.Error()}, "\n")
	if !errors.Is(err, errTun0Partial) || !errors.Is(err, errAppTargetsRetiring) || err.Error() != want {
		t.Fatalf("部分错误缺失或顺序不符 %v", err)
	}
	warnings := []string{vpn.Error(), queue, errAppTargetsRetiring.Error()}
	if rep.Complete || !rep.FirewallUpdated || rep.DevicesRestored != 0 || !reflect.DeepEqual(rep.Warnings, warnings) {
		t.Fatalf("部分恢复回执不符 %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "app_limit.dirty")); err != nil {
		t.Fatalf("缺少旧接口清理通知 %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); !os.IsNotExist(err) {
		t.Fatalf("意外重建整树 %v", err)
	}
}
