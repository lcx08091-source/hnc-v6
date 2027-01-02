package main

import (
	"encoding/json"
	"log"
	"sort"
	"strings"
	"time"
)

// 只为实际展开的时长目标保存凭据。用本地日期、单条规则（含分钟数及修改时间）
// 区分同秒改限，另一台设备的规则变化不使已确认的目标失效。
func appTimeRuleKey(l appTimeLimit, date string) string {
	data, _ := json.Marshal(l)
	return filterDigest([]byte(date), data)[:32]
}

// 归属只包含当前设备及并入它的原始地址。显式拆分应重算，
// 无关设备的合并不应影响本设备已确认的目标。回执不存明文地址。
func appTimeOwnerKey(mac string, aliases map[string]string) string {
	var members []string
	for from := range aliases {
		if resolveMACAlias(aliases, from) == mac {
			members = append(members, from)
		}
	}
	sort.Strings(members)
	return filterDigest([]byte(resolveMACAlias(aliases, mac)), []byte(strings.Join(members, ",")))[:32]
}

// 返回仍有效的旧凭据，供本轮同步未确认时使用。
func (v *filterSync) recordAppTime(dir string, x connSources, prev filterSync, now time.Time) (held map[string]string) {
	if len(v.ActiveApps) == 0 || len(x.apps.TimeLimits) == 0 {
		return
	}
	date := now.Format("20060102")
	aliases, present, err := cachedMACAliases(dir)
	commit := false
	for _, l := range x.apps.TimeLimits {
		if !v.ActiveApps[appEvidenceKey(l.MAC, connBlockSrcAppTime, l.AppID)] {
			continue
		}
		key := appTimeRuleKey(l, date)
		owner := prev.TimeBindings[key]
		if owner == "" || (err == nil && present) {
			owner = appTimeOwnerKey(l.MAC, aliases)
		}
		if v.TimeBindings == nil {
			v.TimeBindings = make(map[string]string)
		}
		v.TimeBindings[key] = owner
		if confirmedAppTime(prev, l, now, aliases, present) {
			if held == nil {
				held = make(map[string]string)
			}
			held[key] = owner
		}
		if prev.TimeBindings[key] != owner {
			commit = true
		}
	}
	// 平常仍按分钟写盘。仅本次新增达限凭据时，先提交其所依据的日表。
	// 磁盘暂不可写时保留待写表，并用同日凭据保护已确认目标，不能取消执行。
	if commit {
		if err := flushAppUsageDays(dir, date); err != nil {
			log.Printf("应用达限日表暂未提交，等待刷新重试: %v", err)
		}
	}
	return held
}

// 部分支持的设备也可能已执行 IPv4 规则。旧版回执没有绑定信息，
// 仍按原有同日及修改时间检查；新回执在有效别名表发生变化时立即失效。
func confirmedAppTime(prev filterSync, l appTimeLimit, now time.Time, aliases map[string]string, present bool) bool {
	if !prev.HadApps || !prev.ActiveApps[appEvidenceKey(l.MAC, connBlockSrcAppTime, l.AppID)] {
		return false
	}
	if prev.State != actionStepVerified && prev.State != actionStepPartial && !(prev.TimeHeld && len(prev.TimeBindings) > 0) {
		return false
	}
	if prev.TimeBindings == nil {
		return prev.At >= l.Ts && prev.At >= dayStart(now).Unix() && prev.At < nextLocalMidnight(now).Unix()
	}
	owner := prev.TimeBindings[appTimeRuleKey(l, now.Format("20060102"))]
	return owner != "" && (!present || owner == appTimeOwnerKey(l.MAC, aliases))
}
