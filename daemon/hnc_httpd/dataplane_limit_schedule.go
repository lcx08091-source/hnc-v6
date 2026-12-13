package main

import (
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type pendingLimitRetry struct {
	key   string
	after time.Time
	wait  time.Duration
}

// 每个策略循环独占，关闭时一起释放。限频按设备及目标隔离，不缓存 UI 或文件签名。
type pendingLimitQueue struct {
	retries      map[string]pendingLimitRetry
	nextScan     time.Time
	ipv6Iface    string
	nextIPv6Scan time.Time
}

func limitSyncStopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

func storedLimitRate(v any) (string, bool) {
	s := strings.TrimSpace(anyToRuleString(v))
	if s == "" {
		return "0", true
	}
	rate, err := strconv.ParseFloat(s, 64)
	kbit := math.Round(rate * 1000)
	if err != nil || math.IsInf(rate, 0) || math.IsNaN(rate) || rate < 0 || kbit > maxRateKbit ||
		(rate > 0 && kbit < minRateKbit) || math.Abs(rate*1000-kbit) > 0.000001 {
		return "", false
	}
	return kbitRateStr(int(kbit)), true
}

// 只扫描已经有预设的规则。热点关闭、没有待处理规则时不读取设备表，不调用 tc。
// 显式离线优先于旧 flat。真正写入前在 actionMu 内再次读取意图。
func (c *limitCtl) syncPendingLimits(stop <-chan struct{}, queue *pendingLimitQueue, now time.Time) int {
	if c == nil || c.hncDir == "" || limitSyncStopped(stop) || now.Before(queue.nextScan) {
		return 0
	}
	queue.nextScan = now.Add(5 * time.Second)
	iface := readHotspotIfaceName(c.hncDir)
	if iface == "" || cleanupRulesSuppressed(c.hncDir) {
		queue.retries = nil
		queue.ipv6Iface = ""
		return 0
	}
	root, err := rulesStore.ReadAll(c.hncDir)
	if err != nil {
		return 0
	}
	devs, _ := root["devices"].(map[string]any)
	candidates := make(map[string]map[string]any)
	for raw, v := range devs {
		mac := strings.ToLower(raw)
		dm, _ := v.(map[string]any)
		if macRE.MatchString(mac) && anyToRuleBool(dm["limit_enabled"]) &&
			(anyToRuleBool(dm["limit_pending_sync"]) || numberStringPositive(anyToRuleString(dm["limit_target_up_mbps"]))) {
			candidates[mac] = dm
		}
	}
	for mac := range queue.retries {
		if candidates[mac] == nil {
			delete(queue.retries, mac)
		}
	}
	if len(candidates) == 0 {
		queue.ipv6Iface = ""
		return 0
	}
	// 调度退避可由测试时钟推进。文件年龄始终使用实际观测时间。
	devices, err := readLimitLiveDevices(c.hncDir, iface, time.Now())
	if err != nil && !os.IsNotExist(err) {
		return 0
	}
	supported, known := readUplinkCapability(c.hncDir)
	var macs []string
	var v6 map[string]string
	scanV6 := queue.ipv6Iface != iface || !now.Before(queue.nextIPv6Scan)
	for mac, dm := range candidates {
		if !anyToRuleBool(dm["limit_pending_sync"]) && (!known || !supported) {
			continue
		}
		if d, ok := devices[mac]; ok {
			if d.Online {
				macs = append(macs, mac)
			}
			continue
		}
		// 缺少一条记录与明确离线是两种状态。只在前者查询 IPv6，所有候选共享快照。
		if scanV6 {
			scanV6 = false
			queue.ipv6Iface = iface
			queue.nextIPv6Scan = now.Add(30 * time.Second)
			v6 = pendingLimitIPv6(iface)
		}
		if v6[mac] != "" {
			macs = append(macs, mac)
		}
	}
	if len(macs) == 0 {
		return 0
	}
	sort.Strings(macs)
	applied := 0
	for _, mac := range macs {
		if limitSyncStopped(stop) {
			return applied
		}
		dm := candidates[mac]
		down, dOK := storedLimitRate(dm["down_mbps"])
		up, uOK := storedLimitRate(dm["up_mbps"])
		target, tOK := storedLimitRate(dm["limit_target_up_mbps"])
		whole := anyToRuleBool(dm["limit_pending_sync"])
		if !dOK || !uOK || !tOK || (down == "0" && up == "0") {
			continue
		}
		if target != "0" {
			if down == "0" || up != "0" || (!whole && (!known || !supported)) {
				continue
			}
			up = target
		}
		if !whole && target == "0" {
			continue
		}
		if up != "0" && down == "0" && known && !supported {
			continue
		}
		key := iface + "|" + devices[mac].IP + "|" + v6[mac] + "|" + down + "|" + up + "|" + strconv.FormatBool(known && supported)
		retry := queue.retries[mac]
		if retry.key == key && now.Before(retry.after) {
			continue
		}
		if c.actionMu != nil {
			c.actionMu.Lock()
		}
		if limitSyncStopped(stop) {
			if c.actionMu != nil {
				c.actionMu.Unlock()
			}
			return applied
		}
		current, found, err := rulesStore.GetDeviceMap(c.hncDir, mac)
		unchanged := err == nil && found && (limitWrite{expected: dm}).matches(current) &&
			readHotspotIfaceName(c.hncDir) == iface && !cleanupRulesSuppressed(c.hncDir)
		if unchanged {
			latest, e := readLimitLiveDevices(c.hncDir, iface, time.Now())
			if key := v6[mac]; key != "" {
				_, present := latest[mac]
				unchanged = (e == nil || os.IsNotExist(e)) && !present && pendingLimitIPv6(iface)[mac] == key
			} else {
				unchanged = e == nil && latest[mac] == devices[mac]
			}
		}
		var result actionResp
		if unchanged {
			result = actionSetLimit(c.hncDir, map[string]string{"mac": mac, "rate_down": down, "rate_up": up}, false, current)
		}
		if c.actionMu != nil {
			c.actionMu.Unlock()
		}
		if !unchanged {
			continue
		}
		if result.OK && result.Status == actionStatusApplied && result.Steps["readback"] != actionStepUnknown {
			applied++
			delete(queue.retries, mac)
			continue
		}
		if queue.retries == nil {
			queue.retries = make(map[string]pendingLimitRetry)
		}
		wait := time.Minute
		if retry.key == key {
			wait = min(10*time.Minute, retry.wait*2)
		}
		queue.retries[mac] = pendingLimitRetry{key: key, wait: wait, after: now.Add(wait)}
	}
	return applied
}
