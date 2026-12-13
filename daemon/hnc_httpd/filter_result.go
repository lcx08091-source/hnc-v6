package main

import (
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
)

// 脚本输出会混有诊断信息。只有末行、唯一字段且内容与本次意图一致的
// 回执才算证据。rc=8 是可用栈已读回但能力降级，不能冒充完整成功。
type filterReceipt map[string]string

func parseFilterReceipt(out, key string) filterReceipt {
	fields := strings.Fields(lastLine(strings.TrimSpace(out)))
	if len(fields) == 0 || !strings.HasPrefix(fields[0], key+"=") {
		return nil
	}
	f := filterReceipt{}
	for _, field := range fields {
		k, v, ok := strings.Cut(field, "=")
		if !ok || k == "" || v == "" || f[k] != "" {
			return nil
		}
		f[k] = v
	}
	return f
}

func (f filterReceipt) number(key string) int {
	n, err := strconv.Atoi(f[key])
	if err != nil || n < 0 || strconv.Itoa(n) != f[key] {
		return -1
	}
	return n
}

func filterRejected(reason, detail string) actionResp {
	return actionResp{Error: reason, Detail: detail, Status: actionStatusFailed}.
		withStep("config", actionStepFailed).withStep("firewall", actionStepSkipped)
}

func filterReadbackFailed(detail string, started bool) actionResp {
	r := actionResp{Error: "configuration changed", Detail: detail, Status: actionStatusPartial}.withStep("config", actionStepUnknown)
	if started {
		return r.withStep("firewall", actionStepUnknown)
	}
	return r.withStep("firewall", actionStepSkipped)
}

func filterResult(reason string, rc int, out string, valid, pending bool) actionResp {
	detail := lastLine(strings.TrimSpace(out))
	if detail == "" {
		detail = fmt.Sprintf("缺少同步回执 (rc=%d)", rc)
	}
	r := actionResp{Detail: detail}.withStep("config", actionStepVerified)
	switch {
	case rc != 0 && rc != 8:
		r.Error = reason
		return r.withStatus(actionStatusPartial).withStep("firewall", actionStepFailed)
	case !valid:
		r.Error = reason
		return r.withStatus(actionStatusPartial).withStep("firewall", actionStepUnknown)
	case rc == 8:
		r.Error = reason
		if pending {
			r = r.withStep("global", actionStepPending)
		}
		return r.withStatus(actionStatusPartial).withStep("firewall", actionStepPartial)
	case pending:
		r.OK = true
		return r.withStatus(actionStatusPendingSync).withStep("firewall", actionStepPending)
	default:
		r.OK = true
		return r.withStatus(actionStatusVerified).withStep("firewall", actionStepVerified)
	}
}

const allHotspotMAC = "00:00:00:00:00:00"

var errEmptyWhitelist = errors.New("请至少保留 1 台真实设备在白名单中（模拟设备不计入，空名单会导致全部真机断网）")

// 只认脚本能识别的布尔 true。字符串 "true"、模拟设备和全零地址不能
// 成为唯一的放行依据。记录完整集合，检测同步期间成员等量替换。
func whitelistMembers(root map[string]any) map[string]bool {
	devs, _ := root["devices"].(map[string]any)
	real := map[string]bool{}
	for key, v := range devs {
		mac := strings.ToLower(key)
		d, _ := v.(map[string]any)
		if validMAC(mac) && mac != allHotspotMAC && mac != "ff:ff:ff:ff:ff:ff" && !isSimMAC(mac) && d["whitelist"] == true {
			real[mac] = true
		}
	}
	return real
}

func applyWhitelist(dir, mac string, enabled bool) actionResp {
	var mode bool
	var members map[string]bool
	err := rulesStore.Mutate(dir, func(root map[string]any) error {
		if mac == "" {
			root["whitelist_mode"] = enabled
		} else {
			updateUniqueMACArrayLocked(root, "whitelist", mac, enabled)
			d, _ := getOrEnsureDeviceEntryLocked(root, mac, true)
			d["whitelist"] = enabled
		}
		if raw, exists := root["whitelist_mode"]; exists {
			var ok bool
			mode, ok = raw.(bool)
			if !ok {
				return errors.New("白名单模式损坏")
			}
		}
		members = whitelistMembers(root)
		if mode && len(members) == 0 {
			return errEmptyWhitelist
		}
		return nil
	})
	if errors.Is(err, errEmptyWhitelist) {
		return filterRejected("empty whitelist", err.Error())
	}
	if err != nil {
		return filterRejected("write failed", err.Error())
	}
	return syncSavedWhitelist(dir, mac, enabled, mode, members)
}

func sameFilterMode(root map[string]any, key string, want bool) bool {
	v, exists := root[key]
	return !exists && !want || v == want
}

func syncSavedWhitelist(dir, mac string, enabled, mode bool, members map[string]bool) actionResp {
	same := func() bool {
		root, err := readControlRules(dir, nil)
		if err != nil || !sameFilterMode(root, "whitelist_mode", mode) || !maps.Equal(members, whitelistMembers(root)) {
			return false
		}
		if mac == "" {
			return true
		}
		devs, _ := root["devices"].(map[string]any)
		d, _ := devs[mac].(map[string]any)
		return d["whitelist"] == enabled
	}
	if !same() {
		return filterReadbackFailed("白名单写入后读回不匹配", false)
	}
	iface := readHotspotIfaceName(dir)
	rc, out := runBin(dir, "whitelist_sync.sh")
	if !same() {
		return filterReadbackFailed("白名单在同步期间发生变化", true)
	}
	f := parseFilterReceipt(out, "WHITELIST")
	pending := f["WHITELIST"] == "pending"
	valid := !mode && rc == 0 && len(f) == 1 && f["WHITELIST"] == "off" ||
		mode && (pending && len(f) == 1 && rc == 0 || f["WHITELIST"] == "on" && len(f) == 2 && f.number("count") == len(members))
	if mode && valid && iface != readHotspotIfaceName(dir) {
		return filterResult("whitelist sync failed", rc, "白名单同步期间热点接口变化，请重新同步", false, false)
	}
	return filterResult("whitelist sync failed", rc, out, valid, pending)
}

func applyQUIC(dir string, on bool) actionResp {
	if err := rulesStore.Mutate(dir, func(root map[string]any) error { root["quic_block"] = on; return nil }); err != nil {
		return filterRejected("write failed", err.Error())
	}
	return syncSavedQUIC(dir, on)
}
func syncSavedQUIC(dir string, on bool) actionResp {
	same := func() bool {
		root, err := readControlRules(dir, nil)
		return err == nil && sameFilterMode(root, "quic_block", on)
	}
	if !same() {
		return filterReadbackFailed("QUIC 设置写入后读回不匹配", false)
	}
	iface := readHotspotIfaceName(dir)
	rc, out := runBin(dir, "quic_block_sync.sh")
	if !same() {
		return filterReadbackFailed("QUIC 设置在同步期间发生变化", true)
	}
	f := parseFilterReceipt(out, "QUIC_BLOCK")
	pending := f["QUIC_BLOCK"] == "pending"
	valid := !on && len(f) == 1 && f["QUIC_BLOCK"] == "off" && rc == 0 ||
		on && rc == 0 && (pending && len(f) == 1 || f["QUIC_BLOCK"] == "on" && len(f) == 2 && isValidHotspotIfaceName(f["iface"])) ||
		on && rc == 8 && len(f) == 2 && f["QUIC_BLOCK"] == "partial" && f["ipv6_filter"] == "unsupported"
	if on && valid && (iface != readHotspotIfaceName(dir) || iface != "" && f["QUIC_BLOCK"] == "on" && iface != f["iface"]) {
		return filterResult("quic block sync failed", rc, "QUIC 回落回执与当前热点接口不一致，请重新同步", false, false)
	}
	return filterResult("quic block sync failed", rc, out, valid, pending)
}
