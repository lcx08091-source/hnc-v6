//go:build linux || android

package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// 单设备操作也会刷新两条整链。仅在归属可确认时使用 IPv6 清单，
// 读取失败时保留旧 IPv6 表，独立提交 IPv4。
func liveDeviceIPv6(dir string, ifaces []string, marked, blocked []fwDevSnapshot) (map[string][]string, error) {
	if len(marked)+len(blocked) == 0 {
		return nil, nil
	}
	if nativeCollectDevIPv6Fn != nil {
		ipv6 := make(map[string][]string)
		for _, list := range [][]fwDevSnapshot{marked, blocked} {
			for _, d := range list {
				if _, ok := ipv6[d.mac]; !ok {
					for _, iface := range ifaces {
						ipv6[d.mac] = append(ipv6[d.mac], nativeCollectDevIPv6Fn(dir, iface, d.mac)...)
					}
				}
			}
		}
		return exclusiveFirewallIPv6(ipv6), nil
	}
	if nativeDumpIPv6NeighFn == nil || v6ResolveIfaceIndexFn == nil || len(ifaces) == 0 {
		return nil, errors.New("IPv6 邻居探测不可用")
	}
	allowed := make(map[int]bool, len(ifaces))
	indexes := make([]int, len(ifaces))
	for i, iface := range ifaces {
		if !isValidHotspotIfaceName(iface) {
			return nil, errors.New("IPv6 邻居接口无效")
		}
		idx, e := v6ResolveIfaceIndexFn(iface)
		if e != nil || idx <= 0 || allowed[idx] {
			return nil, fmt.Errorf("无法确认 %s 接口索引", iface)
		}
		indexes[i], allowed[idx] = idx, true
	}
	neigh, e := nativeDumpIPv6NeighFn(allowed)
	if e != nil {
		return nil, fmt.Errorf("读取 IPv6 邻居失败: %w", e)
	}
	for i, iface := range ifaces {
		if next, e := v6ResolveIfaceIndexFn(iface); e != nil || next != indexes[i] {
			return nil, fmt.Errorf("%s 接口已变化", iface)
		}
	}
	return firewallIPv6FromNeighbors(neigh), nil
}

var nlVerifyDeviceTableFn = verifyDeviceTable

func verifyDeviceTable(bin, table string, payload []byte) error {
	img, e := fwReadImage(bin, table)
	if e != nil {
		return e
	}
	if e = img.verifyDeviceHook(); e != nil {
		return e
	}
	if payload != nil {
		return img.verifyPayload(payload)
	}
	return nil
}

// 提交前只选用入口明确归属 HNC 的表。回读再次核验挂点与完整有序规则，
// 包括目标为空的清除操作。一个协议栈或表失败不抹去另一项的独立结果。
func submitVerifiedDeviceStack(proto string, payload []byte) fwStackSubmit {
	probe, restore := nlResolveRestoreBinFn(proto), nlResolveRestoreBinFn(proto+"-restore")
	if probe == "" || restore == "" {
		missing := fwState(actionStepUnsupported, proto+" or restore binary unavailable")
		return fwStackSubmit{Mangle: missing, Filter: missing, Err: errors.New(missing.Detail)}
	}
	tables := [...]string{"mangle", "filter"}
	var pre [2]error
	var selected []byte
	for i, table := range tables {
		pre[i] = nlVerifyDeviceTableFn(probe, table, nil)
	}
	switch {
	case pre[0] == nil && pre[1] == nil:
		selected = payload
	case pre[0] == nil || pre[1] == nil:
		for _, block := range splitRestorePayloadByTable(payload) {
			for i, table := range tables {
				if pre[i] == nil && bytes.HasPrefix(block, []byte("*"+table+"\n")) {
					selected = append(selected, block...)
				}
			}
		}
	}
	var out fwStackSubmit
	if len(selected) > 0 {
		out = submitFirewallStack(restore, selected)
		// 老固件的报错不一定包含 REJECT。只重试失败的 filter，且只用原快照。
		if pre[1] == nil && out.Filter.State == actionStepFailed && bytes.Contains(selected, []byte("REJECT")) {
			for _, block := range splitRestorePayloadByTable(selected) {
				if !bytes.HasPrefix(block, []byte("*filter\n")) {
					continue
				}
				if e := nlVerifyDeviceTableFn(probe, "filter", nil); e != nil {
					pre[1] = e
					break
				}
				out.Attempts++
				if e := pipeIptablesRestore(restore, []byte(replaceRejectWithDropInRestorePayload(string(block)))); e == nil {
					out.Filter = fwState(actionStepApplied, "DROP")
				} else {
					out.Filter = fwState(actionStepFailed, e.Error())
				}
			}
		}
	}
	states := [...]*fwTableState{&out.Mangle, &out.Filter}
	out.Err = nil
	for i, table := range tables {
		state := states[i]
		err := pre[i]
		if err == nil {
			if state.State == actionStepApplied {
				err = nlVerifyDeviceTableFn(probe, table, payload)
			} else {
				err = fmt.Errorf("%s 提交失败: %s", table, state.Detail)
			}
		}
		if err != nil {
			*state = fwState(actionStepFailed, err.Error())
			out.WholeOK = false
			out.Err = errors.Join(out.Err, err)
		}
	}
	return out
}

// 限速变更不论是设置还是清除都需要 mangle 生效，包括保留黑名单的清除。
func pipeLimitFirewallOnly(dir, iface, mac, ip string, mid int, mark, block bool) error {
	if nlPipeFirewallOnlyFn != nil {
		return nlPipeFirewallOnlyFn(dir, iface, mac, ip, mid, mark, block)
	}
	return commitDeviceFirewallNative(dir, iface, mac, ip, mid, mark, block).errFor(true, block)
}

type blacklistIntent struct {
	blocked bool
	ip      string
	hasIP   bool
}

func readBlacklistIntentFromRoot(root map[string]any, mac string) blacklistIntent {
	d, _ := getOrEnsureDeviceEntryLocked(root, mac, false)
	raw, ok := d["blocked_ip"]
	return blacklistIntent{rmacBlacklistedMACSet(root)[mac], anyToRuleString(raw), ok}
}

// 在同一个跨进程 JSON 事务内更新黑名单和关联地址。回滚只允许还原自己
// 提交的那一版；若另一个配置写者已修改目标，保留新意图并上报冲突。
func storeBlacklistIntent(dir, mac string, want blacklistIntent, expected *blacklistIntent) (blacklistIntent, error) {
	var prev blacklistIntent
	err := rulesStore.Mutate(dir, func(root map[string]any) error {
		prev = readBlacklistIntentFromRoot(root, mac)
		if expected != nil && *expected != prev {
			return errors.New("黑名单或设备地址已由其他操作修改")
		}
		updateUniqueMACArrayLocked(root, "blacklist", mac, want.blocked)
		d, _ := getOrEnsureDeviceEntryLocked(root, mac, want.hasIP)
		if want.hasIP {
			d["blocked_ip"] = want.ip
		} else {
			delete(d, "blocked_ip")
		}
		return nil
	})
	return prev, err
}

func currentBlacklistIntent(dir, iface, mac string, blocked bool) blacklistIntent {
	ip := ""
	if blocked {
		ip = currentClientIPv4(dir, iface, strings.ToLower(strings.TrimSpace(mac)))
	}
	return blacklistIntent{blocked, ip, ip != ""}
}
func refreshBlockedIP(dir, mac string, live blacklistIntent) error {
	root, err := rulesStore.ReadAll(dir)
	if err != nil {
		return err
	}
	prev := readBlacklistIntentFromRoot(root, mac)
	if prev.blocked != live.blocked {
		return errors.New("黑名单状态已改变")
	}
	if prev == live {
		return nil
	}
	_, err = storeBlacklistIntent(dir, mac, live, &prev)
	return err
}
