package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/neigh"
)

const (
	neighRefreshFallbackWindow = 15 * time.Second
	neighDevicesStaleAfter     = 45 * time.Second
	neighSampleCooldown        = 2 * time.Second
	neighStaleMaxConfirmedAgo  = 90 * time.Second
	neighFallbackRegPruneAt    = 16
	neighObservationLimit      = 128 * 8 // 与 devscan 的设备和地址留量一致
)

var (
	neighTestHookInstalled atomic.Bool

	neighDumpIfFn = neigh.DumpIf

	neighIfaceIndexFn = func(ifaceName string) (int, error) {
		ifi, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return 0, err
		}
		return ifi.Index, nil
	}

	neighIfaceReadyFn = defaultNeighIfaceReady

	neighNowFn = time.Now

	neighFallbackRegMtx sync.Mutex
	neighFallbackReg    = make(map[string]*neighFallbackDirState)
)

type neighFallbackDirState struct {
	mtx           sync.Mutex
	armedUntil    time.Time
	cachedIface   string
	cachedIfIndex int
	cachedAt      time.Time
	cachedOK      bool
	observed      neighSnapshot
}

type neighAddress struct {
	mac, ip string
}

type neighEvidence struct {
	at        time.Time
	state     uint16
	rank      int // IPv4、全局/ULA IPv6、链路本地 IPv6 依次降级
	confirmed bool
}

// 成功快照整体替换。释放目录锁后仍可并发读，不能原地修改或保留外部 IP 切片。
type neighSnapshot map[neighAddress]neighEvidence

type neighBestCandidate struct {
	bestIP  string
	best    neighEvidence
	seenSec int64
}

func isHostWiredOrVirtualIface(ifaceName string) bool {
	for _, pfx := range []string{"eth", "ens", "enp", "eno", "docker", "veth", "br-", "virbr"} {
		if strings.HasPrefix(ifaceName, pfx) {
			return true
		}
	}
	return false
}

func defaultNeighIfaceReady(ifaceName string) bool {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" || ifaceName == "lo" {
		return false
	}
	if isCellIface(ifaceName) || isVPNIface(ifaceName) || isHostWiredOrVirtualIface(ifaceName) {
		return false
	}
	return ifaceIPv4(ifaceName) != ""
}

func canUseNeighReadonlyFallback(hncDir string) bool {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return false
	}
	if _, err := os.Lstat(filepath.Join(hncDir, "run", "neigh_fallback.disabled")); !os.IsNotExist(err) {
		return false
	}
	return neighTestHookInstalled.Load() || useNativeDataplane(hncDir)
}

func getNeighFallbackDirState(hncDir string) *neighFallbackDirState {
	cleanDir := filepath.Clean(strings.TrimSpace(hncDir))
	neighFallbackRegMtx.Lock()
	defer neighFallbackRegMtx.Unlock()
	if len(neighFallbackReg) >= neighFallbackRegPruneAt {
		now := neighNowFn()
		for k, entry := range neighFallbackReg {
			if k == cleanDir {
				continue
			}
			entry.mtx.Lock()
			expired := entry.armedUntil.IsZero() || !now.Before(entry.armedUntil)
			entry.mtx.Unlock()
			if expired {
				delete(neighFallbackReg, k)
			}
		}
	}
	st, exists := neighFallbackReg[cleanDir]
	if !exists {
		st = &neighFallbackDirState{}
		neighFallbackReg[cleanDir] = st
	}
	return st
}

func readRefreshToken(hncDir, name string) string {
	b, err := readStatusFile(filepath.Join(hncDir, "run", name), 128)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func observeRefreshAckForNeighFallback(hncDir string) bool {
	_, _, armed := refreshAckState(hncDir)
	return armed
}

// 回执确认与是否启用只读后备相互独立。复用同一对标识，避免重复读取时跨代。
func refreshAckState(hncDir string) (reqToken, ackToken string, armed bool) {
	reqToken = readRefreshToken(hncDir, "devices.refresh")
	ackToken = readRefreshToken(hncDir, "devices.refresh.ack")
	if reqToken == "" || !canUseNeighReadonlyFallback(hncDir) {
		return reqToken, ackToken, false
	}
	st := getNeighFallbackDirState(hncDir)
	now := neighNowFn()
	st.mtx.Lock()
	defer st.mtx.Unlock()
	if ackToken != reqToken {
		st.armedUntil = now.Add(neighRefreshFallbackWindow)
		return reqToken, ackToken, true
	}
	st.armedUntil = time.Time{}
	return reqToken, ackToken, false
}

func readActiveHotspotIfaceFromState(hncDir string) (string, bool) {
	if strings.TrimSpace(hncDir) == "" {
		return "", false
	}
	name := readLiveHotspotState(hncDir).iface
	return name, name != ""
}

func (s *server) mergeReadonlyNeighFallback(devicesPath string, devicesMap map[string]any, nowSec int64) map[string]any {
	if s == nil || s.simActive() {
		return devicesMap
	}
	return mergeNeighReadonlyFallback(s.hncDir, devicesPath, devicesMap, nowSec)
}

func mergeNeighReadonlyFallback(hncDir, devicesPath string, devicesMap map[string]any, nowSec int64) map[string]any {
	if strings.TrimSpace(hncDir) == "" && strings.TrimSpace(devicesPath) != "" {
		hncDir = filepath.Dir(filepath.Dir(devicesPath))
	}
	if !canUseNeighReadonlyFallback(hncDir) {
		return devicesMap
	}
	ifaceName, active := readActiveHotspotIfaceFromState(hncDir)
	if !active || neighIfaceReadyFn == nil {
		return devicesMap
	}
	if strings.TrimSpace(devicesPath) == "" {
		devicesPath = filepath.Join(hncDir, "data", "devices.json")
	}

	st := getNeighFallbackDirState(hncDir)
	entries, now := st.sampleIfTriggered(ifaceName, devicesPath)
	if nowSec <= 0 {
		nowSec = now.Unix()
	}
	if len(entries) == 0 {
		return devicesMap
	}

	byMAC := selectUsableNeighByMAC(entries, devicesMap, now, nowSec)
	if len(byMAC) == 0 {
		return devicesMap
	}

	cloned := cloneDevicesMapForFallback(devicesMap, len(byMAC))
	for mac, cand := range byMAC {
		if existingKey, existingMap, found := findExistingDeviceByMAC(cloned, mac); found {
			currentIP := stringFieldValue(existingMap["ip"])
			last, hasLast := neighLastSeenSec(existingMap["last_seen"])
			// 地址只比较自己的确认时刻，不能借用同一 MAC 下更新的 IPv6 旁证。
			// 切口占位符没有当前地址，保留的旧口时间也不代表当前口已确认。
			if currentIP == "" || currentIP == "-" || (cand.best.rank > 1 && (!hasLast || cand.best.at.Unix() > last) &&
				(cand.best.confirmed || !isDeviceEntryOnline(existingMap, currentIP, nowSec, false))) {
				existingMap["ip"] = cand.bestIP
			}
			if stringFieldValue(existingMap["mac"]) == "" {
				existingMap["mac"] = mac
			}
			if _, hasFirst := existingMap["first_seen"]; !hasFirst {
				existingMap["first_seen"] = float64(cand.seenSec)
			}
			if currentIP == "-" || !hasLast || cand.seenSec > last {
				existingMap["last_seen"] = float64(cand.seenSec)
			}
			cloned[existingKey] = existingMap
			continue
		}
		cloned[mac] = map[string]any{
			"ip":         cand.bestIP,
			"mac":        mac,
			"first_seen": float64(cand.seenSec),
			"last_seen":  float64(cand.seenSec),
		}
	}
	return cloned
}

func (st *neighFallbackDirState) sampleIfTriggered(ifaceName, devicesPath string) (neighSnapshot, time.Time) {
	st.mtx.Lock()
	defer st.mtx.Unlock()
	// 等锁的请求可能乱序到达，进入临界区后再计时，避免误判时钟回拨并重扫。
	now := neighNowFn()
	return st.sampleLocked(ifaceName, devicesPath, now), now
}

func (st *neighFallbackDirState) sampleLocked(ifaceName, devicesPath string, now time.Time) neighSnapshot {
	windowActive := !st.armedUntil.IsZero() && now.Before(st.armedUntil)
	if !windowActive {
		info, statErr := statusFileInfo(devicesPath, statusDevicesMaxBytes)
		if statErr == nil && now.Sub(info.ModTime()) <= neighDevicesStaleAfter {
			return nil
		}
	}

	// 设备表新鲜且不在手动兜底期时，连网卡地址和索引也不查。
	if !neighIfaceReadyFn(ifaceName) {
		st.cachedOK = false
		return nil
	}
	// 同名热点口重建时不能借用上一代的记录，包括冷却期内的空快照。
	ifindex, err := neighIfaceIndexFn(ifaceName)
	if err != nil || ifindex <= 0 {
		st.cachedOK = false
		return nil
	}
	if st.cachedIface != ifaceName || st.cachedIfIndex != ifindex {
		st.cachedIface, st.cachedIfIndex = ifaceName, ifindex
		st.observed = nil
	} else if age := now.Sub(st.cachedAt); age >= 0 && age < neighSampleCooldown {
		if st.cachedOK {
			return st.observed
		}
		return nil
	}
	st.cachedAt = now
	st.cachedOK = false
	dumped, err := neighDumpIfFn(ifindex)
	if err != nil {
		// 读失败不代表旧表项消失。保留其首次观测时间，但不向外返回旧结果。
		return nil
	}
	if after, err := neighIfaceIndexFn(ifaceName); err != nil || after != ifindex {
		return nil
	}

	next := make(neighSnapshot, min(len(dumped), neighObservationLimit))
	for _, e := range dumped {
		if !e.Usable() || (e.IfIndex != 0 && e.IfIndex != ifindex) {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(e.MAC))
		ip := e.IP
		if !validMAC(mac) || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" ||
			ip.To16() == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			continue
		}
		key := neighAddress{mac, ip.String()}
		if e.ConfirmedAgo < 0 || e.UpdatedAgo < 0 {
			continue
		}
		sample := observeNeighFallback(st.observed[key], e, now)
		if first, ok := next[key]; ok && !sample.stronger(first) {
			continue
		}
		next[key] = sample
		if len(next) > neighObservationLimit {
			// 残缺快照不能作为地址消失的证据，避免过期项因容量淘汰反复上线。
			return nil
		}
	}
	st.observed = next
	st.cachedOK = true
	return next
}

func observeNeighFallback(prev neighEvidence, e neigh.Entry, now time.Time) neighEvidence {
	sample := neighEvidence{at: now, state: e.State, rank: 1, confirmed: e.HasCacheInfo}
	if e.IP.To4() != nil {
		sample.rank = 3
	} else if !e.IP.IsLinkLocalUnicast() {
		sample.rank = 2
	}
	if e.HasCacheInfo {
		sample.at = now.Add(-e.ConfirmedAgo)
	}
	if prev.at.IsZero() || prev.at.After(now) {
		return sample
	}

	// 无确认时间的旧系统只计首次发现或转入 REACHABLE 的事件。
	// 单向探测、状态老化或再次读到同一 ARP 表项都不能延长在线时间。
	reachable := e.State&neigh.NUDReachable != 0
	if !e.HasCacheInfo {
		if !reachable || e.State == prev.state {
			sample.at, sample.confirmed = prev.at, prev.confirmed
		}
	} else if prev.confirmed && sample.at.After(prev.at) {
		if !reachable || (prev.state == e.State && sample.at.Sub(prev.at) < 250*time.Millisecond) {
			sample.at = prev.at
		}
	}
	return sample
}

func (n neighEvidence) stronger(other neighEvidence) bool {
	if n.confirmed != other.confirmed {
		return n.confirmed
	}
	if !n.at.Equal(other.at) {
		return n.at.After(other.at)
	}
	// NUD 状态从 REACHABLE 到 PROBE 的数值由小到大，确认时刻相同优先可达。
	return n.state < other.state
}

func selectUsableNeighByMAC(snapshot neighSnapshot, devices map[string]any, now time.Time, nowSec int64) map[string]neighBestCandidate {
	// 同一地址不能重复分给不同设备。新鲜设备表优先，内核候选打平则不推断。
	owners := make(map[string]string, len(snapshot))
	for key, sample := range snapshot {
		age := now.Sub(sample.at)
		if age < 0 || age > neighStaleMaxConfirmedAgo || (sample.state&neigh.NUDStale != 0 && age == neighStaleMaxConfirmedAgo) {
			continue
		}
		if old, ok := owners[key.ip]; ok && old != key.mac {
			owners[key.ip] = ""
		} else {
			owners[key.ip] = key.mac
		}
	}
	for rawMAC, raw := range devices {
		dm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ip := net.ParseIP(stringFieldValue(dm["ip"]))
		if ip == nil {
			continue
		}
		addr := ip.String()
		owner := owners[addr]
		if owner == "" || !isDeviceEntryOnline(dm, addr, nowSec, false) {
			continue
		}
		mac := stringFieldValue(dm["mac"])
		if mac == "" {
			mac = strings.TrimSpace(rawMAC)
		}
		if !strings.EqualFold(mac, owner) {
			delete(owners, addr)
		}
	}
	byMAC := make(map[string]neighBestCandidate, len(owners))
	for ip, mac := range owners {
		if mac == "" {
			continue
		}
		sample := snapshot[neighAddress{mac, ip}]
		prev := byMAC[mac]
		// 同种地址按最近确认、状态、地址顺序选，消除内核返回顺序的影响。
		if sample.rank > prev.best.rank || (sample.rank == prev.best.rank &&
			(sample.stronger(prev.best) || (!prev.best.stronger(sample) && ip < prev.bestIP))) {
			prev.bestIP, prev.best = ip, sample
		}
		prev.seenSec = max(prev.seenSec, sample.at.Unix())
		byMAC[mac] = prev
	}
	return byMAC
}

func neighLastSeenSec(v any) (int64, bool) {
	if n, ok := toInt64(v); ok {
		return n, true
	}
	if jn, ok := v.(json.Number); ok {
		if i, err := jn.Int64(); err == nil {
			return i, true
		}
		if f, err := jn.Float64(); err == nil {
			return int64(f), true
		}
	}
	return 0, false
}

func cloneDevicesMapForFallback(src map[string]any, extraCap int) map[string]any {
	cloned := make(map[string]any, len(src)+extraCap)
	for k, v := range src {
		if inner, isMap := v.(map[string]any); isMap {
			cp := make(map[string]any, len(inner)+2)
			for ik, iv := range inner {
				cp[ik] = iv
			}
			cloned[k] = cp
		} else {
			cloned[k] = v
		}
	}
	return cloned
}

func findExistingDeviceByMAC(cloned map[string]any, mac string) (string, map[string]any, bool) {
	if raw, exists := cloned[mac]; exists {
		if dm, isMap := raw.(map[string]any); isMap {
			return mac, dm, true
		}
	}
	for k, raw := range cloned {
		dm, isMap := raw.(map[string]any)
		if !isMap {
			continue
		}
		if strings.EqualFold(k, mac) || strings.EqualFold(stringFieldValue(dm["mac"]), mac) {
			return k, dm, true
		}
	}
	return "", nil, false
}

func stringFieldValue(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func resetNeighFallbackStateForTest() {
	neighFallbackRegMtx.Lock()
	neighFallbackReg = make(map[string]*neighFallbackDirState)
	neighFallbackRegMtx.Unlock()
}
