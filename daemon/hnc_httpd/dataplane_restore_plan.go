package main

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// JSON 是当前权威的配置源。只有旧版本仅存在 flat 时，才读取严格校验的兼容快照。
// 毁损、双写中断或未知版本不能解释成清空应用限速。
func readRestoreAppLimits(dir string) (AppLimitFile, error) {
	appLimitMu.Lock()
	defer appLimitMu.Unlock()
	f, e := readAppLimits(dir)
	if e != nil {
		return f, e
	}
	_, sourceErr := os.Lstat(filepath.Join(dir, appLimitsJSONRelPath))
	if sourceErr != nil && !os.IsNotExist(sourceErr) {
		return f, sourceErr
	}
	flat, e := readStatusFile(filepath.Join(dir, appLimitsFlatRelPath), appLimitConfigMaxBytes)
	if e != nil && !os.IsNotExist(e) {
		return f, e
	}
	if sourceErr == nil {
		if e == nil {
			old, err := parseAppLimitFlat(flat)
			if err != nil {
				return f, err
			}
			if !sameActiveAppLimits(f, old) {
				return f, errors.New("应用限速配置与脚本清单未同步")
			}
		}
		return f, nil
	}
	return parseAppLimitFlat(flat)
}

// 两边都已校验唯一性。只比较生效的应用与速率，重建顺序始终以 JSON 为准。
func sameActiveAppLimits(f, flat AppLimitFile) bool {
	active := make(map[string]float64, len(flat.Items))
	for _, it := range flat.Items {
		active[appLimitOwnerKey(it.MAC, it.AppID)] = it.DownMbps
	}
	for _, it := range f.Items {
		if it.DownMbps <= 0 {
			continue
		}
		key := appLimitOwnerKey(it.MAC, it.AppID)
		if active[key] != it.DownMbps {
			return false
		}
		delete(active, key)
	}
	return len(active) == 0
}

var appFlatNumber = regexp.MustCompile(`^[0-9]+([.][0-9]+)?([eE][+-]?[0-9]+)?$`)

func parseAppLimitFlat(flat []byte) (AppLimitFile, error) {
	f := AppLimitFile{Version: 1, Items: []AppLimitItem{}}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(flat), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return f, errors.New("旧版应用限速清单损坏")
		}
		mac := canonMAC(fields[0])
		key := appLimitOwnerKey(mac, fields[1])
		rate, e := strconv.ParseFloat(fields[2], 64)
		if mac == "" || !validAppID(fields[1]) || seen[key] || e != nil || !appFlatNumber.MatchString(fields[2]) || math.IsNaN(rate) || rate <= 0 || rate > 10000 {
			return f, errors.New("旧版应用限速配置非法或重复")
		}
		seen[key] = true
		f.Items = append(f.Items, AppLimitItem{MAC: mac, AppID: fields[1], DownMbps: rate})
	}
	return f, nil
}

func validateRestoreSlots(root map[string]any) error {
	if !ruleSnapshotAvailable(root) {
		return errors.New("设备或封禁清单格式错误")
	}
	devices, _ := root["devices"].(map[string]any)
	seen := map[string]bool{}
	used := [100]bool{}
	for k, v := range devices {
		mac := strings.ToLower(strings.TrimSpace(k))
		if !macRE.MatchString(mac) || seen[mac] || k != strings.TrimSpace(k) {
			return errors.New("设备 MAC 无效或重复")
		}
		seen[mac] = true
		dm, _ := v.(map[string]any)
		if _, found := dm["mark_id"]; !found {
			continue
		}
		val := anyToRuleString(dm["mark_id"])
		mid, err := strconv.Atoi(val)
		if err != nil || strconv.Itoa(mid) != val || mid < 0 || mid > 99 || used[mid] {
			return fmt.Errorf("设备 %s 的 mark_id 无效或冲突", mac)
		}
		if mid > 0 {
			used[mid] = true
		}
	}
	return nil
}

func readRestoreInputs(dir string) (map[string]any, AppLimitFile, map[string]bool, error) {
	af, err := readRestoreAppLimits(dir)
	if err != nil {
		return nil, af, nil, err
	}
	var names []string
	owners := map[string]bool{}
	active := 0
	for _, it := range af.Items {
		if it.DownMbps == 0 {
			continue
		}
		active++
		if active > v6AppLimitMaxSlots {
			return nil, af, nil, errors.New("应用限速超过可用槽位")
		}
		if _, e := mbpsStrToBytesPerSec(strconv.FormatFloat(it.DownMbps, 'f', -1, 64)); e != nil {
			return nil, af, nil, e
		}
		if !owners[it.MAC] {
			owners[it.MAC] = true
			names = append(names, it.MAC)
		}
	}
	sort.Strings(names)
	root, err := rulesStore.ReadAll(dir)
	if err == nil {
		err = validateRestoreSlots(root)
	}
	if err != nil {
		return nil, af, nil, err
	}
	// 一次写锁覆盖整份规划的设备槽位分配；槽位耗尽时不能遗留一半的预分配。
	need := false
	for _, mac := range names {
		dm, _, e := inspectDeviceSlots(root, mac)
		if e != nil {
			return nil, af, nil, e
		}
		if anyToRuleInt(dm["mark_id"]) < 1 {
			need = true
			break
		}
	}
	if need {
		err = rulesStore.Mutate(dir, func(r map[string]any) error {
			if e := validateRestoreSlots(r); e != nil {
				return e
			}
			for _, mac := range names {
				if _, e := allocMarkIDFromRootLocked(dir, r, mac); e != nil {
					return e
				}
			}
			return nil
		})
		if err == nil {
			root, err = rulesStore.ReadAll(dir)
		}
		if err == nil {
			err = validateRestoreSlots(root)
		}
	}
	return root, af, owners, err
}

func appFirewallIPs(addrs []string, v6 bool) []string {
	out := make([]string, 0, len(addrs))
	seen := map[string]bool{}
	for _, raw := range addrs {
		ip := net.ParseIP(raw)
		if ip == nil || !ip.IsGlobalUnicast() || (ip.To4() == nil) != v6 {
			continue
		}
		v := ip.String()
		if !seen[v] {
			out = append(out, v)
			seen[v] = true
		}
	}
	return out
}

// 与 apply_app_limits.sh 对齐。没有在线归属或没有目标地址的应用只保留配置，
// 不消耗正在使用的正交槽位，不计成已经下发的应用类。
func (s *server) restoreActiveAppLimits(af AppLimitFile, mids map[string]int, v4 map[string]string, v6 map[string][]string) ([]V6AppLimitSlotAssignment, int, error) {
	required := 0
	for _, it := range af.Items {
		if it.DownMbps == 0 {
			continue
		}
		if mids[it.MAC] < 1 || mids[it.MAC] > 99 {
			return nil, 0, errors.New("应用限速缺少设备槽位")
		}
		required++
	}
	if required == 0 {
		return nil, 0, nil
	}
	plan := s.planAppLimitFile(af, mids)
	if len(plan) != required {
		return nil, 0, errors.New("应用限速规划不完整")
	}
	var active []V6AppLimitSlotAssignment
	for _, a := range plan {
		a.IPv4Targets = appFirewallIPs(a.IPv4Targets, false)
		a.IPv6Targets = appFirewallIPs(a.IPv6Targets, true)
		if (v4[a.MAC] == "" && len(v6[a.MAC]) == 0) || len(a.IPv4Targets)+len(a.IPv6Targets) == 0 {
			continue
		}
		a.Slot = len(active) + 1
		a.ClassMinor = v6AppLimitMinorStart + uint16(a.Slot-1)
		a.ClassID = fmt.Sprintf("1:%x", a.ClassMinor)
		a.MarkVal = uint32(a.Slot) << 26 & DefaultAppLimitMarkMask
		active = append(active, a)
	}
	return active, required - len(active), nil
}
