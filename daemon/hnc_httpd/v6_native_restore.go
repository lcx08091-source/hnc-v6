package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 单设备错误只排除该设备，全局错误使整轮不可核验。保留每条警告，
// 返回第一个硬错误。叶子重放的错误另行汇总，能力受限时不重建整树。
type nativeRestoreProgress struct {
	report        *V6NativeRestoreReport
	failed        map[string]bool
	globalFailure bool
	firstErr      error

	// 这三种缺口不触发整树重试，按下列优先级在最后合并。
	retiring       bool
	vpnErr         error
	queueConflicts map[string]bool
}

func (p *nativeRestoreProgress) failAll(err error) {
	if err != nil {
		p.globalFailure = true
		p.recordFailure(err)
	}
}

func (p *nativeRestoreProgress) failDevice(mac string, err error) {
	if err != nil {
		p.failed[mac] = true
		p.recordFailure(fmt.Errorf("%s: %w", mac, err))
	}
}

func (p *nativeRestoreProgress) recordFailure(err error) {
	p.report.Warnings = append(p.report.Warnings, err.Error())
	if p.firstErr == nil {
		p.firstErr = err
	}
}

func (p *nativeRestoreProgress) blocked(mac string) bool {
	return p.globalFailure || p.failed[mac]
}

func (p *nativeRestoreProgress) publish(dir string, start time.Time, err error) error {
	rep := p.report
	// 已登记应用专项清理和 VPN 错误都要保留。配置冲突需用户消除，
	// 与 IPv6 覆盖缺口一样，仅在无其它错误时直接返回给 HTTP 部分成功判定。
	if p.retiring {
		err = errors.Join(err, errAppTargetsRetiring)
	}
	if p.vpnErr != nil {
		err = errors.Join(err, p.vpnErr)
	}
	if err == nil {
		switch {
		case len(p.queueConflicts) > 0:
			err = errNativeAppQueueConflict
		case len(rep.IPv6Partial) > 0:
			err = errNativeIPv6Partial
		}
	}
	rep.Complete = err == nil
	if err != nil {
		// VPN 警告可能已经存在，仍要保留其后发生的独立错误。
		reported := strings.Join(rep.Warnings, "\n")
		for _, line := range strings.Split(err.Error(), "\n") {
			if line != "" && !strings.Contains(reported, line) {
				rep.Warnings = append(rep.Warnings, line)
			}
		}
	}
	rep.DurationMs = math.Round(float64(time.Since(start).Microseconds())/10.0) / 100.0
	globalV6Subtrees.mu.Lock()
	globalV6Subtrees.lastRestore = *rep
	globalV6Subtrees.mu.Unlock()

	// 落盘轻量运行态摘要供诊断页查阅
	if b, mErr := json.Marshal(rep); mErr == nil {
		_ = os.MkdirAll(filepath.Join(dir, "run"), 0o755)
		_ = discoverWriteAtomic(filepath.Join(dir, "run", "v6_native_restore.json"), append(b, '\n'))
	}
	return err
}

type nativeRestoreLeaf uint8

const (
	restoreDefaultLeaf nativeRestoreLeaf = iota
	restoreDelayLeaf
	restoreSQMLeaf
)

type nativeRestoreDevice struct {
	mac, ipv4, ipv4Iface  string
	mid                   int
	minor                 uint16
	dnBps, upBps          uint64
	leaf                  nativeRestoreLeaf
	appQoSOn, pendingSync bool
	apps                  []V6AppLimitSlotAssignment
}

func (d nativeRestoreDevice) ipv4On(iface string) string {
	if d.ipv4Iface != "" && d.ipv4Iface != iface {
		return ""
	}
	return d.ipv4
}

func (d nativeRestoreDevice) needsUplink() bool {
	return d.upBps > 0 || d.leaf != restoreDefaultLeaf
}

type nativeRestorePlan struct {
	root           map[string]any
	rows           limitDeviceRows
	liveIPv4       map[string]string
	appFile        AppLimitFile
	appConfigured  bool
	devices        []nativeRestoreDevice
	mids           map[string]int
	inactiveUplink []int
}

// 接口协调可能写入 LAN/VPN 规则，必须先核验配置、地址和设备策略。
// readRestoreInputs 已校验设备对象、MAC 和非零 mark_id 的唯一性。
func planNativeRestore(dir string, p *nativeRestoreProgress) (nativeRestorePlan, error) {
	var plan nativeRestorePlan
	root, appFile, appMACs, err := readRestoreInputs(dir)
	if err != nil {
		return plan, err
	}
	rows, err := readLimitDeviceRows(dir, time.Now())
	if err != nil && !os.IsNotExist(err) {
		return plan, fmt.Errorf("设备清单不可用: %w", err)
	}
	plan.root, plan.rows, plan.appFile = root, rows, appFile
	plan.mids = make(map[string]int)
	p.queueConflicts = make(map[string]bool)
	devices, _ := root["devices"].(map[string]any)
	for rawMAC, rawObj := range devices {
		mac := strings.ToLower(rawMAC)
		dm, _ := rawObj.(map[string]any)
		mid := anyToRuleInt(dm["mark_id"])
		minor, err := htbClassMinorForMid(mid)
		if err != nil {
			if anyToRuleBool(dm["limit_enabled"]) || anyToRuleBool(dm["app_qos"]) || deviceHasUplinkQdiscOwner(dm) {
				p.failAll(fmt.Errorf("设备 %s 的 mark_id 无效", mac))
			}
			continue
		}
		d := nativeRestoreDevice{
			mac: mac, mid: mid, minor: minor,
			pendingSync: anyToRuleBool(dm["limit_pending_sync"]),
		}
		if (anyToRuleBool(dm["limit_enabled"]) || legacyDeviceLimit(dm)) && !d.pendingSync {
			var de, ue error
			d.dnBps, de = mbpsStrToBytesPerSec(anyToRuleString(dm["down_mbps"]))
			d.upBps, ue = mbpsStrToBytesPerSec(anyToRuleString(dm["up_mbps"]))
			if de != nil || ue != nil {
				p.failAll(fmt.Errorf("设备 %s 的限速配置无效", mac))
				continue
			}
		}
		if d.upBps == 0 {
			plan.inactiveUplink = append(plan.inactiveUplink, mid)
		}
		switch {
		case deviceHasDelayOwner(dm):
			d.leaf = restoreDelayLeaf
		case anyToRuleBool(dm["sqm_enabled"]):
			d.leaf = restoreSQMLeaf
		}
		d.appQoSOn = anyToRuleBool(dm["app_qos"]) && d.leaf != restoreDelayLeaf
		if appMACs[mac] && d.leaf != restoreDefaultLeaf {
			// 旧版已写入的冲突只影响本设备的叶子。保留设备总限额和配置，
			// 不替用户选择互斥项，也不阻断其他设备的恢复。
			p.queueConflicts[mac] = true
			delete(appMACs, mac)
			d.appQoSOn = false
			p.report.Warnings = append(p.report.Warnings, fmt.Sprintf("设备 %s 的应用限速与独占队列冲突，子队列未恢复", mac))
		}
		if d.dnBps == 0 && !d.needsUplink() && !d.appQoSOn && !appMACs[mac] {
			continue
		}
		plan.mids[mac] = mid
		plan.devices = append(plan.devices, d)
	}
	if p.firstErr != nil {
		return plan, p.firstErr
	}
	sort.Ints(plan.inactiveUplink)
	sort.Slice(plan.devices, func(i, j int) bool { return plan.devices[i].mac < plan.devices[j].mac })
	plan.appConfigured = len(appMACs) > 0
	if len(p.queueConflicts) > 0 {
		kept := appFile.Items[:0]
		for _, it := range appFile.Items {
			if p.queueConflicts[it.MAC] && it.DownMbps > 0 {
				p.report.AppLimitPending++
				continue
			}
			kept = append(kept, it)
		}
		plan.appFile.Items = kept
	}
	return plan, nil
}

// 配置错误在拓扑变更前拒绝。原生匹配和防火墙最多共同保证 16 个，
// 更小的显式上限必须同时约束原生过滤器和随后交给脚本的已确认子集。
func nativeRestoreIPv6Limit() (int, error) {
	raw := os.Getenv("HNC_V6_MAX_ADDRS")
	if raw == "" || ipv6StackStateFn() == fwStackDisabled {
		return v6IPv6MaxAddrs, nil
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n < 1 || n > 256 {
		return 0, errors.New("IPv6 地址上限无效")
	}
	return min(int(n), v6IPv6MaxAddrs), nil
}

type nativeRestorePorts struct {
	names   []string
	indexes []int
	allowed map[int]bool
	ifb     int
}

func checkNativeRestorePorts(dir string, snap V6MultiIfaceSnapshot) (nativeRestorePorts, error) {
	ports := nativeRestorePorts{allowed: make(map[int]bool)}
	for _, ds := range snap.ManagedDownstreams {
		if !ds.ShapeEnabled {
			continue
		}
		if !isValidHotspotIfaceName(ds.Name) || ds.Ifindex <= 0 || ports.allowed[ds.Ifindex] || !limitRootLive(dir, ds.Name, ds.Ifindex) {
			return ports, fmt.Errorf("恢复前无法核验接口或 HNC 队列归属: %s (%d)", ds.Name, ds.Ifindex)
		}
		ports.allowed[ds.Ifindex] = true
		ports.names = append(ports.names, ds.Name)
		ports.indexes = append(ports.indexes, ds.Ifindex)
	}
	ports.ifb, _ = v6ResolveIfaceIndexFn("ifb0")
	if ports.ifb > 0 && !limitRootLive(dir, "ifb0", ports.ifb) {
		return ports, errors.New("ifb0 非 HNC 所有，停止写入")
	}
	return ports, nil
}

type nativeRestoreIPv6 struct {
	required     bool
	firewall, tc map[string][]string
	ifindex      map[string]int
}

func (rep *V6NativeRestoreReport) selectRestoreIPv6(ports nativeRestorePorts, devices []nativeRestoreDevice, limit int) (nativeRestoreIPv6, error) {
	var v6 nativeRestoreIPv6
	var neighbors map[string][]net.IP
	var partial map[string]V6NativeIPv6Partial
	v6.required, rep.IPv6Skipped = restoreRequiresIPv6(ports.names)
	if v6.required {
		candidates, err := restoreIPv6Candidates(ports.allowed)
		if err != nil {
			return v6, fmt.Errorf("IPv6 邻居清单不可用: %w", err)
		}
		partial = make(map[string]V6NativeIPv6Partial)
		neighbors = selectIPv6Neighbors(candidates, v6IPv6MaxAddrs, partial)
		if len(ports.names) > 1 {
			v6.ifindex = make(map[string]int)
			for mac, ips := range neighbors {
				for _, ip := range ips {
					key := ip.String()
					v6.ifindex[key] = candidates[mac][key].ifindex
				}
			}
		}
	}
	v6.firewall = firewallIPv6FromNeighbors(neighbors)
	// HNC_V6_MAX_ADDRS 只约束设备 TC 分类器。黑名单和防火墙继续
	// 使用原来的地址范围，并与 TC 共享同一份归属和优先级证据。
	v6.tc = make(map[string][]string, len(devices))
	for _, d := range devices {
		ips := v6.firewall[d.mac]
		reason := partial[d.mac]
		if len(ips) > limit {
			reason.OverCapacity += len(ips) - limit
			ips = ips[:limit]
		}
		v6.tc[d.mac] = ips
		if reason.Conflicts == 0 && reason.OverCapacity == 0 {
			continue
		}
		if rep.IPv6Partial == nil {
			rep.IPv6Partial = make(map[string]V6NativeIPv6Partial)
		}
		reason.MarkID, reason.Selected = d.mid, len(ips)
		rep.IPv6Partial[d.mac] = reason
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("设备 %s IPv6 已选 %d 个地址，归属冲突 %d 个，超过上限 %d 个",
			d.mac, reason.Selected, reason.Conflicts, reason.OverCapacity))
	}
	return v6, nil
}

type nativeRestoreFirewall struct {
	families    []fwRestoreFamily
	targets     appTargets
	assignments []V6AppLimitSlotAssignment
}

// 应用只采用当前设备所在口的地址。缺少设备行时仍按邻居确认 IPv6，
// 明确离线或冲突时不回填。设备打标和黑名单保留独立的邻居证据。
func (plan *nativeRestorePlan) bindClients(ports nativeRestorePorts, v6 nativeRestoreIPv6) (map[string][]string, map[string]string) {
	clients := plan.rows.forPorts(ports.names)
	plan.liveIPv4 = make(map[string]string, len(clients))
	downstream := make(map[string]string)
	for mac, d := range clients {
		if d.IP != "" {
			plan.liveIPv4[mac] = d.IP
			if d.Iface != "" {
				downstream[d.IP] = d.Iface
			}
		}
	}
	for i := range plan.devices {
		d := &plan.devices[i]
		d.ipv4, d.ipv4Iface = clients[d.mac].IP, clients[d.mac].Iface
	}
	if !plan.appConfigured {
		return nil, nil
	}
	byIndex := make(map[int]string, len(ports.names))
	for i, idx := range ports.indexes {
		byIndex[idx] = ports.names[i]
	}
	app6 := make(map[string][]string)
	for mac, ips := range v6.firewall {
		d, present := clients[mac]
		if present && !d.Online && !d.CheckIPv6 {
			continue
		}
		for _, ip := range ips {
			if len(ports.names) > 1 {
				name := d.Iface
				if idx := v6.ifindex[ip]; idx != 0 {
					name = byIndex[idx]
				}
				if name == "" || d.Iface != "" && d.Iface != name {
					continue
				}
				downstream[ip] = name
			}
			app6[mac] = append(app6[mac], ip)
		}
	}
	return app6, downstream
}

// 先完成两族预检，再登记接口。设备队列与双栈应用链共享同一份限速槽位。
func (s *server) prepareNativeRestoreFirewall(plan *nativeRestorePlan, ports nativeRestorePorts, v6 nativeRestoreIPv6, rep *V6NativeRestoreReport) (nativeRestoreFirewall, error) {
	var fw nativeRestoreFirewall
	appIPv6, downstream := plan.bindClients(ports, v6)
	assignments, pending, err := s.restoreActiveAppLimits(plan.appFile, plan.mids, plan.liveIPv4, appIPv6)
	if err != nil {
		return fw, err
	}
	rep.AppLimitPending += pending
	fw.assignments = assignments
	var app4, app6 []byte
	if len(assignments) > 0 {
		byMid := make(map[int][]V6AppLimitSlotAssignment)
		for i := range assignments {
			assignments[i].downstream = downstream
			a := assignments[i]
			byMid[a.Mid] = append(byMid[a.Mid], a)
		}
		for i := range plan.devices {
			d := &plan.devices[i]
			d.apps = byMid[d.mid]
		}
		app4, app6 = BuildAppLimitFirewallPayloads(assignments, plan.liveIPv4, appIPv6)
	}
	dev4, dev6 := buildFirewallPayloadsWithIPv6(s.hncDir, plan.root, plan.liveIPv4, v6.firewall, false)
	fw.families, err = prepareFirewallFamilies(dev4, dev6, app4, app6, v6.required)
	if err != nil {
		return fw, err
	}
	fw.targets, err = beginNativeAppTargets(s.hncDir, ports.names, ports.indexes, plan.appConfigured)
	return fw, err
}

// 每次提交都要满足 mangle 和 filter，清理、重挂和统计挂点操作结束后再次整表读回。
func (fw nativeRestoreFirewall) apply(dir string, devices []nativeRestoreDevice, lease *nativeDPLease, rep *V6NativeRestoreReport) (retErr error) {
	appIPv6, err := beginNativeAppIPv6(dir, fw.families, lease.current)
	if err != nil {
		return errors.Join(err, markLimitRepair(dir), triggerAppLimitApply(dir))
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, markLimitRepair(dir))
		}
		// 设备重放和应用专项清理是两个独立入口。即使没有设备规则，
		// 应用脚本仍须在恢复失败时获得可消费的重试通知。
		if appIPv6.marker != nil && !rep.FirewallUpdated {
			retErr = errors.Join(retErr, triggerAppLimitApply(dir))
		}
	}()
	for _, f := range fw.families {
		if f.current == nil {
			f.current = lease.current
		}
		if err := f.apply(); err != nil {
			return err
		}
	}
	for _, d := range devices {
		if validStrictIPv4(d.ipv4) {
			ensureNativeIPv4StatsRule(fw.families[0].bin, d.ipv4)
		}
	}
	for _, f := range fw.families {
		if err := f.verify(); err != nil {
			return err
		}
	}
	if err := appIPv6.finish(); err != nil {
		return err
	}
	rep.FirewallUpdated = true
	return nil
}

func (p *nativeRestoreProgress) syncRestoreSnapshots(dir string, plan *nativeRestorePlan, ports nativeRestorePorts, v6 nativeRestoreIPv6, lease *nativeDPLease) {
	// 全部邻居确认后才可写已同步快照，避免失败后脚本误判为无需重试。
	if !p.globalFailure && v6.required {
		up := make(map[string]bool)
		for _, d := range plan.devices {
			if p.failed[d.mac] {
				delete(plan.mids, d.mac)
			} else if d.needsUplink() {
				up[d.mac] = true
			}
		}
		synced, err := nativeSyncIPv6FiltersCore(dir, ports.indexes, ports.ifb, plan.mids, up, v6.tc)
		p.report.IPv6AddrsSynced = synced
		p.failAll(err)
	}
	// 同一热点切回纯 IPv4 时不再同步 IPv6 分类器，但仍要清除旧的容量告警。
	// 探测未知时仍走邻居核验，读取或恢复失败时保留原记录。
	if p.firstErr == nil && len(ports.indexes) == 1 {
		p.failAll(syncNativeIPv6Capacity(dir, ports.names[0], ports.indexes[0], p.report.IPv6Partial, lease.current))
	}
	if p.firstErr == nil {
		p.failAll(publishAppQoSProfile(dir, *p.report, ports.indexes))
	}
}

func (p *nativeRestoreProgress) replayQueues(dir string, plan *nativeRestorePlan, ports nativeRestorePorts, v6Limit int) (firstErr error, retry bool) {
	if !useNativeDataplane(dir) {
		return nil, false
	}
	for _, d := range plan.devices {
		if p.blocked(d.mac) || p.queueConflicts[d.mac] || d.leaf == restoreDefaultLeaf {
			continue
		}
		var leaf *nativeIPv6Leaf
		if coverage, ok := p.report.IPv6Partial[d.mac]; ok && len(ports.indexes) == 1 && ports.ifb > 0 &&
			(coverage.Selected > 0 || validStrictIPv4(d.ipv4)) {
			leaf = &nativeIPv6Leaf{ap: ports.indexes[0], ifb: ports.ifb, limit: v6Limit}
		}
		var err error
		switch d.leaf {
		case restoreDelayLeaf:
			err = replayNativeDelay(dir, ports.names, d.mac, d.ipv4, d.mid, leaf)
		case restoreSQMLeaf:
			err = replayNativeSQM(dir, ports.names, d.mac, d.ipv4, d.mid, leaf)
		}
		if err != nil {
			retry = retry || queueReplayNeedsRetry(err)
			p.failed[d.mac] = true
			msg := fmt.Sprintf("设备队列未完整恢复 (%s): %v", d.mac, err)
			p.report.Warnings = append(p.report.Warnings, msg)
			if firstErr == nil {
				firstErr = errors.New(msg)
			}
		}
	}
	return firstErr, retry
}

func (s *server) finishNativeRestore(p *nativeRestoreProgress, plan *nativeRestorePlan, ports nativeRestorePorts, v6Limit int, pending []nativePoliceFallback) error {
	queueErr, retryQueue := p.replayQueues(s.hncDir, plan, ports, v6Limit)
	for _, f := range pending {
		if !p.blocked(f.mac) {
			p.failDevice(f.mac, f.apply(s.hncDir, ports.names))
		}
	}

	// HNC-07 重建 tc 树后立即重放根带宽仲裁结果，再按依赖重放 Express 并读回核验，
	// 防止设备规则刷新冲掉温控、5G 自适应或静态总限速。
	var primary string
	var idx int
	if len(ports.names) > 0 {
		primary, idx = ports.names[0], ports.indexes[0]
	}
	fin := finishRestoreNow(s, primary, idx, false)
	expressDownOnly := fin.onlyExpressDownstream()
	if !fin.OK && !expressDownOnly {
		p.failAll(errors.New("restore finalize: " + fin.Detail))
	}
	if p.firstErr != nil || retryQueue {
		if err := markLimitRepair(s.hncDir); err != nil {
			p.failAll(fmt.Errorf("无法登记恢复重试: %w", err))
		}
	}

	// 离线预设只能在单设备事务核实在线身份、双向分类及速率后提交。
	// 全量重放不会预先删除 limit_pending_sync，也不会将待同步设备计为成功。
	rep := p.report
	for _, d := range plan.devices {
		if p.blocked(d.mac) || p.queueConflicts[d.mac] || d.pendingSync {
			continue
		}
		if _, partial := rep.IPv6Partial[d.mac]; !partial {
			rep.DevicesRestored++
		}
		rep.AppLimitClasses += len(d.apps)
		if d.appQoSOn {
			rep.AppQoSDevices++
		}
	}
	if rep.AppQoSDevices > 0 {
		if err := writeNativeRestoreAppQoSPlan(s.hncDir, primary, plan.root, s.currentAppQoSIPv4()); err != nil {
			p.failAll(errors.Join(fmt.Errorf("app QoS plan: %w", err), triggerAppLimitApply(s.hncDir)))
		} else if err := v6RestoreAppQoSFn(s.hncDir); err != nil {
			p.failAll(fmt.Errorf("app QoS sync: %w", err))
		}
		if p.globalFailure {
			rep.DevicesRestored, rep.AppLimitClasses, rep.AppQoSDevices = 0, 0, 0
			p.failAll(markLimitRepair(s.hncDir))
		}
	}

	err := errors.Join(p.firstErr, queueErr)
	if expressDownOnly {
		// 单独的上行能力限制不改变已核实的限速结果，也不安排整树反复重建。
		return errors.Join(err, errExpressDownOnly)
	}
	return err
}
