package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// 目标清单是跨入口的候选索引。它不提供修改内核的权限，操作前仍要核实
// ifindex、根、父类、叶子及分类器。读写双方均须持 tc_action.lock。
const (
	appTargetFile = "app_limits.targets"
	maxAppTargets = 64
)

var errAppTargetsRetiring = errors.New("旧接口应用子树等待核验回收")

type appTarget struct {
	name   string
	index  int
	retire bool
}
type appTargets []appTarget

func appDownstreamName(name string) bool {
	return isValidHotspotIfaceName(name) && (hncAPIfaceRE.MatchString(name) || hncAPMaybeIfaceRE.MatchString(name) ||
		hncUSBTetherRE.MatchString(name) || hncBTTetherRE.MatchString(name) || name == "wlan0")
}

func (targets appTargets) encode() ([]byte, error) {
	if len(targets) > maxAppTargets {
		return nil, errors.New("应用限速目标过多")
	}
	var b strings.Builder
	used := map[int]bool{}
	prev := ""
	for _, t := range targets {
		if !appDownstreamName(t.name) || t.name <= prev || t.index < 1 || t.index > 2147483647 || used[t.index] {
			return nil, fmt.Errorf("应用限速目标无效或重复 %q (%d)", t.name, t.index)
		}
		mode := "active"
		if t.retire {
			mode = "retire"
		}
		fmt.Fprintf(&b, "%s %d %s\n", t.name, t.index, mode)
		used[t.index] = true
		prev = t.name
	}
	return []byte(b.String()), nil
}

func readAppTargets(dir string) (appTargets, error) {
	b, _, err := readBackupRegular(filepath.Join(dir, "run", appTargetFile), 4096)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var targets appTargets
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		f := strings.Split(line, " ")
		if len(f) != 3 || (f[2] != "active" && f[2] != "retire") {
			return nil, errors.New("应用限速接口清单格式错误")
		}
		index, e := strconv.Atoi(f[1])
		if e != nil {
			return nil, e
		}
		targets = append(targets, appTarget{f[0], index, f[2] == "retire"})
	}
	want, err := targets.encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(want, b) {
		return nil, errors.New("应用限速接口清单非规范格式")
	}
	return targets, nil
}

// 只认明确的接口消失。sysfs 单次读取失败时由内核整表核对，枚举失败要重试。
func appTargetIndex(name string) (int, error) {
	if idx, err := v6ResolveIfaceIndexFn(name); err == nil && idx > 0 {
		return idx, nil
	}
	links, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, link := range links {
		if link.Name == name {
			if link.Index <= 0 {
				return 0, errors.New("无法确认应用限速接口代次")
			}
			return link.Index, nil
		}
	}
	return 0, nil
}

// 已退出整形但仍然存在的原接口要保留至 Shell 清理完成。换代后禁止把
// 同名新接口当作旧口。重新进入活动集合时须由本轮已核实的根决定。
func mergeAppTargets(old appTargets, names []string, indexes []int, resolve func(string) (int, error)) (appTargets, error) {
	if len(names) != len(indexes) {
		return nil, errors.New("应用限速接口代次不完整")
	}
	current := make(map[string]bool, len(names))
	var targets appTargets
	for i, name := range names {
		current[name] = true
		targets = append(targets, appTarget{name, indexes[i], false})
	}
	for _, t := range old {
		if current[t.name] {
			continue
		}
		idx, err := resolve(t.name)
		if err != nil {
			return nil, err
		}
		if idx == t.index {
			t.retire = true
			targets = append(targets, t)
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].name < targets[j].name })
	_, err := targets.encode()
	return targets, err
}

func updateAppRecord(dir, name string, data []byte) error {
	path := filepath.Join(dir, "run", name)
	old, _, err := readBackupRegular(path, 1<<20)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(data) == 0 {
		if os.IsNotExist(err) {
			return nil
		}
		return os.Remove(path)
	}
	if bytes.Equal(old, data) {
		return nil
	}
	return writeFileAtomicWithPerm(path, data, 0600)
}

// 旧版原生恢复既可能没有 .devs，也可能早已切换了主口。仅在尚无目标清单
// 时查找仍有应用类的同代次接口。这里不下发任何指令，清理要另验完整签名。
func legacyAppTargets(dir string, names []string, dump func(int) (map[string]HTBClassStat, error)) (appTargets, error) {
	run := filepath.Join(dir, "run")
	entries, err := os.ReadDir(run)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	active := make(map[string]bool, len(names))
	for _, name := range names {
		active[name] = true
	}
	var prior appTargets
	for _, entry := range entries {
		name, ok := strings.CutPrefix(entry.Name(), "tc_ifindex_")
		if !ok || !appDownstreamName(name) || active[name] {
			continue
		}
		b, _, err := readBackupRegular(filepath.Join(run, entry.Name()), 128)
		if err != nil {
			return nil, err
		}
		idx, err := appTargetIndex(name)
		if err != nil {
			return nil, err
		}
		if idx <= 0 || strings.TrimSpace(string(b)) != strconv.Itoa(idx) {
			continue
		}
		classes, err := dump(idx)
		if err != nil {
			return nil, fmt.Errorf("无法核验旧接口 %s 的应用限速: %w", name, err)
		}
		for _, cl := range classes {
			minor := uint16(cl.HandleRaw)
			if cl.HandleRaw>>16 == 1 && ((minor >= v6AppLimitMinorStart && minor < v6AppLimitMinorStart+uint16(v6AppLimitMaxSlots)) ||
				(minor > v6AppLimitDefBase && minor <= v6AppLimitDefBase+99)) {
				prior = append(prior, appTarget{name, idx, true})
				break
			}
		}
	}
	return prior, nil
}

// 先记录可能写到的接口，防止中途退出后留下只有次接口才有的孤儿子树。
// 之前的 Shell 签名不能继续代表新一代原生应用队列及防火墙。
func beginNativeAppTargets(dir string, names []string, indexes []int, configured bool) (appTargets, error) {
	old, err := readAppTargets(dir)
	if err != nil {
		return nil, err
	}
	if len(old) == 0 {
		old, err = legacyAppTargets(dir, names, nlDumpHTBClassStats)
		if err != nil {
			return nil, err
		}
	}
	var targets appTargets
	if configured || len(old) > 0 {
		targets, err = mergeAppTargets(old, names, indexes, appTargetIndex)
		if err != nil {
			return nil, err
		}
		b, err := targets.encode()
		if err != nil {
			return nil, err
		}
		if err = updateAppRecord(dir, appTargetFile, b); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"app_limits.full_state.sig", "app_limits.applied.sig"} {
		if err := updateAppRecord(dir, name, nil); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

// 在所有活动下游核验成功后才发布可供旧入口识别的状态。未收尾时保留
// targets 作为重试线索。索引最后回收，防止多文件提交中断后丢失待办。
func (targets appTargets) finish(dir string, configured bool, assignments []V6AppLimitSlotAssignment, defaults map[uint16]uint16, live map[string]string) error {
	if len(assignments) > 0 && (!configured || len(targets) == 0) {
		return errors.New("应用限速子树缺少目标接口")
	}
	var devs, tree strings.Builder
	var keep appTargets
	retiring := map[string]bool{}
	for _, t := range targets {
		if t.retire {
			keep = append(keep, t)
			retiring[t.name] = true
			continue
		}
		if !limitRootLive(dir, t.name, t.index) {
			return fmt.Errorf("应用限速接口 %s 已换代或根队列丢失", t.name)
		}
		if configured {
			keep = append(keep, t)
		}
		seen := map[int]bool{}
		for _, a := range assignments {
			mid := a.Mid
			cid := classIDStringForMid(mid)
			if cid == "" || a.Slot < 1 || a.Slot > v6AppLimitMaxSlots || a.ClassMinor != v6AppLimitMinorStart+uint16(a.Slot-1) {
				return errors.New("应用限速子类标识无效")
			}
			if !seen[mid] {
				ip := live[a.MAC]
				if !validLimitDeviceIPv4(ip) {
					ip = "-"
				}
				fmt.Fprintf(&devs, "%s %s\n", t.name, cid)
				fmt.Fprintf(&tree, "DEV %s %s %d %s\n", t.name, cid, mid, ip)
				def := v6AppLimitDefBase + uint16(mid)
				if minor, _ := htbClassMinorForMid(mid); defaults[def] == minor {
					fmt.Fprintf(&tree, "DEF %s 1:%s 1:%x\n", t.name, cid, def)
				}
				seen[mid] = true
			}
			fmt.Fprintf(&tree, "APP %s 1:%s 1:%x\n", t.name, cid, a.ClassMinor)
		}
	}
	if len(retiring) > 0 {
		// 若上轮在删除最后一条子类后中断，仍需要父类提示来补叶子。
		// 不带入已退役接口的旧 IP、应用子类或已生效设备清单。
		old, _, err := readBackupRegular(filepath.Join(dir, "run", "app_limits.tree"), 1<<20)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		seen := map[string]bool{}
		for _, line := range strings.Split(string(old), "\n") {
			f := strings.Fields(line)
			if len(f) != 5 || f[0] != "DEV" || !retiring[f[1]] {
				continue
			}
			mid, err := strconv.Atoi(f[3])
			key := f[1] + " " + f[2]
			if err == nil && f[2] == classIDStringForMid(mid) && !seen[key] {
				fmt.Fprintf(&tree, "DEV %s %d -\n", key, mid)
				seen[key] = true
			}
		}
	}
	if err := updateAppRecord(dir, "app_limits.tree", []byte(tree.String())); err != nil {
		return err
	}
	if err := updateAppRecord(dir, "app_limits.devs", []byte(devs.String())); err != nil {
		return err
	}
	if len(retiring) > 0 {
		if err := triggerAppLimitApply(dir); err != nil {
			return err
		}
	}
	b, err := keep.encode()
	if err != nil {
		return err
	}
	if err := updateAppRecord(dir, appTargetFile, b); err != nil {
		return err
	}
	if len(retiring) > 0 {
		return errAppTargetsRetiring
	}
	return nil
}
