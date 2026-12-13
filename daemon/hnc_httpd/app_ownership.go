package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 按设备和下游分别保存持有关系。调用方只用它阻止误删，内核改写前
// 仍须核验本代 HTB、父类、分类器和子类。不要用历史提示接管队列。
type appClassKey struct{ iface, cid string }
type appOwners struct {
	limits       map[string]bool
	classes, qos map[appClassKey]bool
}

func classIDStringForMid(mid int) string {
	if mid == 1 {
		return "100"
	}
	if mid >= 2 && mid <= 99 {
		return strconv.Itoa(mid)
	}
	return ""
}

func appSlotValid(cid string) bool {
	n, err := strconv.Atoi(cid)
	return err == nil && n >= 2 && n <= 100 && strconv.Itoa(n) == cid
}

func (a appOwners) limited(iface, mac string, mid int) bool {
	return a.limits[strings.ToLower(strings.TrimSpace(mac))] || a.classes[appClassKey{iface, classIDStringForMid(mid)}]
}

func (a appOwners) priority(iface string, mid int, dm map[string]any) bool {
	return anyToRuleBool(dm["app_qos"]) || a.qos[appClassKey{iface, classIDStringForMid(mid)}]
}

func (a appOwners) holds(iface, mac string, mid int, dm map[string]any) bool {
	return a.limited(iface, mac, mid) || a.priority(iface, mid, dm)
}

func (a appOwners) activeLimits() bool { return len(a.limits) != 0 || len(a.classes) != 0 }

// 设备限速与弱网需保护两个配置源中任一侧的有效持有者。全量重建则仍使用
// readRestoreAppLimits 的一致性要求，禁止选取不一致的配置去重建应用子树。
func readAppOwners(dir string) (appOwners, error) {
	if strings.TrimSpace(dir) == "" {
		return appOwners{}, nil
	}
	cfg, err := readAppLimits(dir)
	if err != nil {
		return appOwners{}, fmt.Errorf("app_limits.json: %w", err)
	}
	a := appOwners{limits: map[string]bool{}, classes: map[appClassKey]bool{}, qos: map[appClassKey]bool{}}
	for _, it := range cfg.Items {
		if it.DownMbps > 0 {
			a.limits[it.MAC] = true
		}
	}
	flat, err := readStatusFile(filepath.Join(dir, appLimitsFlatRelPath), appLimitConfigMaxBytes)
	if err != nil && !os.IsNotExist(err) {
		return appOwners{}, err
	}
	if len(flat) > 0 {
		old, err := parseAppLimitFlat(flat)
		if err != nil {
			return appOwners{}, err
		}
		for _, it := range old.Items {
			a.limits[it.MAC] = true
		}
	}
	for _, name := range []string{"app_limits.devs", "app_limits.tree", "app_qos.state", "app_qos.pending"} {
		raw, err := readStatusFile(filepath.Join(dir, "run", name), appLimitConfigMaxBytes)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return appOwners{}, err
		}
		slots := a.classes
		if strings.HasPrefix(name, "app_qos.") {
			slots = a.qos
		}
		for n, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			var iface, cid string
			if name != "app_limits.tree" {
				if len(f) == 2 {
					iface, cid = f[0], f[1]
				}
			} else if len(f) == 5 && f[0] == "DEV" {
				// 退役接口的 DEV 可能只是待回收的父类提示。只有子类占用叶子。
				mid, e := strconv.Atoi(f[3])
				if e == nil && isValidHotspotIfaceName(f[1]) && classIDStringForMid(mid) == f[2] {
					continue
				}
			} else if len(f) == 4 && (f[0] == "APP" || f[0] == "DEF") && strings.HasPrefix(f[2], "1:") {
				iface, cid = f[1], strings.TrimPrefix(f[2], "1:")
			}
			if !isValidHotspotIfaceName(iface) || !appSlotValid(cid) {
				return appOwners{}, fmt.Errorf("%s 第 %d 行无效", name, n+1)
			}
			slots[appClassKey{iface, cid}] = true
			slots[appClassKey{"", cid}] = true
		}
	}
	return a, nil
}

func appOwnerConflict() actionResp {
	return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "应用队列记录不可用，已保留原设置。请修复应用限速或优先级配置后重试。"}
}

func hasActiveAppLimitsState(dir string) bool {
	a, err := readAppOwners(dir)
	return err == nil && a.activeLimits()
}

func markAppLimitsDirtyIfNeeded(dir string) error {
	a, err := readAppOwners(dir)
	if err != nil {
		return errors.Join(errors.New("应用队列记录不可读"), err)
	}
	if !a.activeLimits() {
		return nil
	}
	return triggerAppLimitApply(dir)
}
