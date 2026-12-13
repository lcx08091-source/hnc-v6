// rmac_guard.go — HNC v5.38.0: 随机 MAC 高置信度无感继承 + 短命随机 MAC 槽位回收 + 客户端互访隔离
// (v5.38.0 移除陌生新随机 MAC 默认限速/默认隔离护栏，避免新连入设备被误限速或隔离；旧版残留没有所有权凭据，保留现有限制供人工核对)
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/alert"
)

const (
	rmacAutoInheritedMax = 1024
	rmacAutoInheritedTTL = int64(90 * 86400)
)

type rmacPolicy struct {
	AutoInherit        bool `json:"auto_inherit"`
	AutoInheritScore   int  `json:"auto_inherit_score"`
	ClientIsolation    bool `json:"client_isolation"`
	EphemeralGCMinutes int  `json:"ephemeral_gc_minutes"`
}

type rmacAutoInheritRec struct {
	OldMAC  string `json:"old_mac"`
	OldName string `json:"old_name,omitempty"`
	Score   int    `json:"score"`
	Ts      int64  `json:"ts"`
}

type rmacGuardEntry struct {
	Mode      string `json:"mode"`
	AppliedAt int64  `json:"applied_at"`
	LastSeen  int64  `json:"last_seen"`
}

type rmacStateFile struct {
	readErr       error
	Version       int                           `json:"version"`
	AutoInherited map[string]rmacAutoInheritRec `json:"auto_inherited,omitempty"`
	Guarded       map[string]rmacGuardEntry     `json:"guarded,omitempty"` // v5.37 旧护栏，不能据此删除当前用户规则
}

// 严格锁序: rmacReconcileMu -> s.actionMu -> 子模块锁 -> macArchiveMu -> rmacMu -> macMergeMu -> macAliasMu。
// 持 s.actionMu 时严禁反拿 rmacReconcileMu(统一经 triggerRMACReconcileAsync 单缓冲 channel 非阻塞唤醒串行后台协程)。
var (
	rmacReconcileMu  sync.Mutex
	rmacMu           sync.Mutex
	rmacFlushedLS    = map[string]map[string]int64{} // hncDir -> (offline random mac -> flushed last_seen 水位)
	rmacAsyncRunners sync.Map                        // *server -> *rmacAsyncRunner
)

type rmacAsyncRunner struct {
	wakeCh  chan struct{}
	running atomic.Bool
}

func (s *server) triggerRMACReconcileAsync() {
	if s == nil {
		return
	}
	actual, _ := rmacAsyncRunners.LoadOrStore(s, &rmacAsyncRunner{
		wakeCh: make(chan struct{}, 1),
	})
	r := actual.(*rmacAsyncRunner)
	select {
	case r.wakeCh <- struct{}{}:
	default:
	}
	if r.running.CompareAndSwap(false, true) {
		go func() {
			for {
				select {
				case <-r.wakeCh:
					s.rmacReconcile(time.Now())
				default:
					r.running.Store(false)
					if len(r.wakeCh) > 0 && r.running.CompareAndSwap(false, true) {
						continue
					}
					return
				}
			}
		}()
	}
}

func defaultRMACPolicy() rmacPolicy {
	return rmacPolicy{
		AutoInherit:        true,
		AutoInheritScore:   85,
		ClientIsolation:    false,
		EphemeralGCMinutes: 30,
	}
}

func normalizeRMACPolicy(p rmacPolicy) rmacPolicy {
	if p.AutoInheritScore < 65 || p.AutoInheritScore > 100 {
		p.AutoInheritScore = 85
	}
	if p.EphemeralGCMinutes < 5 || p.EphemeralGCMinutes > 1440 {
		p.EphemeralGCMinutes = 30
	}
	return p
}

func rmacPolicyPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "rmac_policy.json")
}

func rmacStatePath(hncDir string) string {
	return filepath.Join(hncDir, "data", "rmac_guard_state.json")
}

// 只有首装缺省才启用自动继承，损坏文件不能回退为启用。
func checkedRMACPolicy(hncDir string) (rmacPolicy, error) {
	b, _, err := readBackupRegular(rmacPolicyPath(hncDir), mergeSnapshotMax)
	def := defaultRMACPolicy()
	if os.IsNotExist(err) {
		return def, nil
	}
	var p *rmacPolicy
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil || p == nil || p.AutoInherit && p.AutoInheritScore != 0 && (p.AutoInheritScore < 65 || p.AutoInheritScore > 100) {
		def.AutoInherit = false
		return def, errors.New("随机 MAC 策略读取失败，已暂停自动继承")
	}
	return normalizeRMACPolicy(*p), nil
}

func loadRMACPolicy(hncDir string) rmacPolicy {
	p, _ := checkedRMACPolicy(hncDir)
	return p
}

func saveRMACPolicy(hncDir string, p rmacPolicy) error {
	p = normalizeRMACPolicy(p)
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if _, err := checkedRMACPolicy(hncDir); err != nil {
		return err
	}
	return writeFileAtomicWithPerm(rmacPolicyPath(hncDir), append(b, '\n'), 0600)
}

// pruneRMACAutoInherited 按 90 天 TTL 与 1024 条容量上限裁剪 AutoInherited, 返回是否有变动。
func pruneRMACAutoInherited(m map[string]rmacAutoInheritRec, now int64) bool {
	if len(m) == 0 {
		return false
	}
	changed := false
	if now > 0 {
		for k, rec := range m {
			if rec.Ts > 0 && now-rec.Ts > rmacAutoInheritedTTL {
				delete(m, k)
				changed = true
			}
		}
	}
	if len(m) > rmacAutoInheritedMax {
		type kv struct {
			mac string
			ts  int64
		}
		all := make([]kv, 0, len(m))
		for k, rec := range m {
			all = append(all, kv{mac: k, ts: rec.Ts})
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].ts != all[j].ts {
				return all[i].ts < all[j].ts
			}
			return all[i].mac < all[j].mac
		})
		drop := len(m) - rmacAutoInheritedMax
		for i := 0; i < drop; i++ {
			delete(m, all[i].mac)
		}
		changed = true
	}
	return changed
}

func loadRMACState(hncDir string) rmacStateFile {
	st := rmacStateFile{Version: 2}
	if err := optionalMergeObject(rmacStatePath(hncDir), &st); err != nil {
		st = rmacStateFile{readErr: err}
	} else if st.Version < 0 || st.Version > 2 {
		st = rmacStateFile{readErr: errors.New("不支持的自动继承记录版本")}
	}
	if st.AutoInherited == nil {
		st.AutoInherited = map[string]rmacAutoInheritRec{}
	}
	if st.Guarded == nil {
		st.Guarded = map[string]rmacGuardEntry{}
	}
	return st
}

func saveRMACState(hncDir string, st rmacStateFile) error {
	return saveRMACStateAt(hncDir, st, time.Now().Unix())
}

func saveRMACStateAt(hncDir string, st rmacStateFile, now int64) error {
	if st.readErr != nil {
		return st.readErr
	}
	st.Version = 2
	pruneRMACAutoInherited(st.AutoInherited, now)
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if len(b) > mergeSnapshotMax {
		return errors.New("自动继承记录过大")
	}
	return writeFileAtomicWithPerm(rmacStatePath(hncDir), b, 0600)
}

func rmacLiveIP(raw any, now int64) string {
	dm, _ := raw.(map[string]any)
	ip := strings.TrimSpace(asString(dm["ip"]))
	ls, _ := toInt64(dm["last_seen"])
	if !rmacValidCleanIP(ip) || dm["online"] == false || ls != 0 && (ls < now-120 || ls > now+5) {
		return ""
	}
	return ip
}

// 旧版只保存模式和时间，无法证明当前规则仍是旧版加的。仅在确认
// 对应限制已不存在时移除记录，绝不据此放开用户后来设置的黑名单或限速。
func pruneLegacyGuards(hncDir string, now int64) rmacStateFile {
	rmacMu.Lock()
	st := loadRMACState(hncDir)
	var rules map[string]ruleState
	if st.readErr == nil && len(st.Guarded) > 0 {
		rmacMu.Unlock()
		var err error
		rules, err = readRuleStates(hncDir)
		if _, statErr := os.Lstat(rulesFilePath(hncDir)); err != nil || statErr != nil {
			return st
		}
		rmacMu.Lock()
		st = loadRMACState(hncDir)
	}
	defer rmacMu.Unlock()
	changed := pruneRMACAutoInherited(st.AutoInherited, now)
	for mac, g := range st.Guarded {
		if rules == nil || !validMAC(mac) {
			continue
		}
		r := rules[strings.ToLower(mac)]
		if g.Mode == "quarantine" && !r.bl || (g.Mode == "limit" || g.Mode == "throttle") && !r.limit {
			delete(st.Guarded, mac)
			changed = true
		}
	}
	if changed {
		st.readErr = saveRMACStateAt(hncDir, st, now)
	}
	return st
}

func rmacReconnected(arch *macMergeArchive, raw any, now int64) bool {
	if rmacLiveIP(raw, now) == "" {
		return false
	}
	dm, _ := raw.(map[string]any)
	ls, _ := toInt64(dm["last_seen"])
	rx, _ := toInt64(dm["rx_bytes"])
	tx, _ := toInt64(dm["tx_bytes"])
	return !arch.OldInDevicesAtMerge || ls > arch.OldLastSeenAtMerge && ls > arch.MergedAt ||
		arch.OldBytesAtMerge > 0 && max(rx, 0)+max(tx, 0) > arch.OldBytesAtMerge
}

func (st *rmacStateFile) canAutoMigrate(a, b string) bool {
	if st.readErr != nil {
		return false
	}
	for k := range st.Guarded {
		if strings.EqualFold(k, a) || strings.EqualFold(k, b) {
			return false
		}
	}
	return true
}

// rmacReconcile 在后台 MacMergeLoop 周期或策略变更异步唤醒协程内串行执行:
//  0. 核对旧版本遗留的陌生随机 MAC 默认限速/隔离护栏, 并裁剪过期 AutoInherited;
//     0.5 旧 MAC 重新上线自动无损秒拆(核验合并后真实重连水位);
//  1. 高置信度随机 MAC 自动无感继承(旧设备离线 + 未命中 MutexApart + 综合评分 >= auto_inherit_score);
//  2. 离线短命无规则随机 MAC 自动清理陈旧邻居与记录, 防止 /24 租约池膨胀。
func (s *server) rmacReconcile(now time.Time) {
	if s == nil {
		return
	}
	rmacReconcileMu.Lock()
	defer rmacReconcileMu.Unlock()

	pol := loadRMACPolicy(s.hncDir)
	nowU := now.Unix()

	if s.draining.Load() {
		return
	}
	st0 := pruneLegacyGuards(s.hncDir, nowU)
	if st0.readErr != nil {
		return
	}

	devsRaw := readJSONMap(filepath.Join(s.hncDir, "data", "devices.json"))
	onlineIP := map[string]string{}
	onlineIPSet := map[string]bool{}
	offlineIPs := map[string][]string{}
	lastSeenMap := map[string]int64{}
	byMAC := map[string]any{}
	for m, v := range devsRaw {
		dm, _ := v.(map[string]interface{})
		if dm == nil {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(m))
		ls, _ := toInt64(dm["last_seen"])
		lastSeenMap[mac] = ls
		byMAC[mac] = dm
		ip := strings.TrimSpace(asString(dm["ip"]))
		if rmacLiveIP(v, nowU) != "" {
			onlineIP[mac] = ip
			onlineIPSet[ip] = true
		} else {
			if ip != "" && ip != "-" {
				offlineIPs[mac] = append(offlineIPs[mac], ip)
			}
			if ip6 := strings.TrimSpace(asString(dm["ipv6"])); ip6 != "" && ip6 != "-" && ip6 != ip {
				offlineIPs[mac] = append(offlineIPs[mac], ip6)
			}
		}
	}

	// 0.5 旧 MAC 重新上线自动无损秒拆: 先用内存缓存别名表零磁盘快筛 onlineIP[oldMAC] != ""
	{
		fastAliases := loadMACAliases(s.hncDir)
		var onlineMergedOld []string
		for oldMAC := range fastAliases {
			if onlineIP[oldMAC] != "" {
				onlineMergedOld = append(onlineMergedOld, oldMAC)
			}
		}
		if len(onlineMergedOld) > 0 {
			sort.Strings(onlineMergedOld)
			for _, oldMAC := range onlineMergedOld {
				toMAC := resolveMACAlias(fastAliases, fastAliases[oldMAC])
				arch := findMacMergeArchive(s.hncDir, oldMAC, toMAC, nowU)
				if arch == nil || arch.ManualReview {
					continue
				}
				if !st0.canAutoMigrate(oldMAC, toMAC) || !rmacReconnected(arch, byMAC[oldMAC], nowU) {
					continue
				}
				oldName := arch.FromName
				if oldName == "" {
					oldName = arch.FromSnap.DeviceName
				}
				if oldName == "" {
					oldName = oldMAC
				}
				toName := arch.ToName
				if toName == "" {
					toName = toMAC
				}
				s.actionMu.Lock()
				// 等待其他动作期间，用户可能已经改绑、拆分或重新合并，设备也可能再次离线。
				latest := findMacMergeArchive(s.hncDir, oldMAC, toMAC, nowU)
				devLatest := readJSONMap(filepath.Join(s.hncDir, "data", "devices.json"))
				if s.draining.Load() || latest == nil || latest.MergedAt != arch.MergedAt || !rmacReconnected(latest, devLatest[oldMAC], nowU) {
					s.actionMu.Unlock()
					continue
				}
				res, err := s.deviceUnmerge(oldMAC, toMAC, true, now)
				review := errors.Is(err, errMergeReview)
				if review {
					_ = markMergeForReview(s.hncDir, latest, nowU)
				}
				s.actionMu.Unlock()
				if review {
					cfg := alert.NewConfig(s.hncDir)
					if alert.LoadConfig(cfg.AlertsConfigPath).Enabled {
						_ = alert.Append(cfg.AlertsJSONLPath, alert.Alert{
							ID: "mac_merge_review_" + strings.ReplaceAll(oldMAC, ":", "") + "_" + strconv.FormatInt(latest.MergedAt, 10),
							Ts: nowU, Kind: "mac_merge_review", MAC: oldMAC,
							Detail: "旧设备已上线，合并后设置有变化或无法比对，已保留绑定，请手动核对",
						})
					}
				}
				if err == nil {
					detail := fmt.Sprintf("检测到旧设备「%s」(%s)重新连入热点，已自动拆分与「%s」(%s)的合并", oldName, oldMAC, toName, toMAC)
					if len(res.Warnings) > 0 {
						detail += "，部分设置待核验"
					}
					cfg := alert.NewConfig(s.hncDir)
					if alert.LoadConfig(cfg.AlertsConfigPath).Enabled {
						_ = alert.Append(cfg.AlertsJSONLPath, alert.Alert{
							ID:     "mac_merge_unmerge_auto_" + strings.ReplaceAll(oldMAC, ":", "") + "_" + strconv.FormatInt(nowU, 10),
							Ts:     nowU,
							Kind:   "mac_merge_unmerge_auto",
							MAC:    oldMAC,
							Detail: detail,
							Extra: map[string]interface{}{
								"from_mac": oldMAC, "to_mac": toMAC,
								"old_mac": oldMAC, "new_mac": toMAC,
								"from_name": oldName, "to_name": toName,
							},
						})
					}
				}
			}
		}
	}

	rulesSnap, rulesErr := readControlRules(s.hncDir, nil)
	if rulesErr != nil && !os.IsNotExist(rulesErr) {
		return
	}
	blSet := rmacBlacklistedMACSet(rulesSnap)
	names, _ := loadDeviceNames(filepath.Join(s.hncDir, deviceNamesRelPath))

	// 1. 高置信度无感继承
	if pol.AutoInherit {
		macMergeMu.Lock()
		mf := loadMacMergeFile(s.hncDir)
		macMergeMu.Unlock()
		aliases := loadMACAliases(s.hncDir)

		sugMACs := make([]string, 0, len(mf.Suggestions))
		for m := range mf.Suggestions {
			sugMACs = append(sugMACs, m)
		}
		sort.Strings(sugMACs)

		for _, newMAC := range sugMACs {
			cands := mf.Suggestions[newMAC]
			if len(cands) == 0 || onlineIP[newMAC] == "" || !isRandomizedMAC(newMAC) {
				continue
			}
			best := cands[0]
			if best.Score < pol.AutoInheritScore || best.Score > 100 || onlineIP[best.OldMAC] != "" || !st0.canAutoMigrate(newMAC, best.OldMAC) {
				continue
			}
			if _, gone := aliases[newMAC]; gone {
				continue
			}
			if _, gone := aliases[best.OldMAC]; gone {
				continue
			}
			if _, dis := mf.Dismissed[macMergeDismissKey(newMAC, best.OldMAC)]; dis {
				continue
			}
			if isMacMutexApart(mf, newMAC, best.OldMAC, nowU) {
				continue
			}
			// 永久红线守卫: 若旧候选处于黑名单且新设备无明确匹配的真实非垃圾主机名,
			// 严禁自动强制合并(仅保留前端建议供机主手动确认, 绝不默认阻拦随机 MAC 新访客)!
			if blSet[strings.ToLower(best.OldMAC)] &&
				!rmacHasMatchedRealHostname(mf.Profiles[newMAC], mf.Profiles[best.OldMAC], devsRaw[newMAC], devsRaw[best.OldMAC]) {
				continue
			}
			oldName := macDisplayName(names, mf, best.OldMAC)

			s.actionMu.Lock()
			polLatest := loadRMACPolicy(s.hncDir)
			latestRules, rulesErr := readControlRules(s.hncDir, nil)
			blLatest := rmacBlacklistedMACSet(latestRules)
			devLatest := readJSONMap(filepath.Join(s.hncDir, "data", "devices.json"))
			rmacMu.Lock()
			stLatest := loadRMACState(s.hncDir)
			rmacMu.Unlock()
			macMergeMu.Lock()
			mfLatest := loadMacMergeFile(s.hncDir)
			_, disNow := mfLatest.Dismissed[macMergeDismissKey(newMAC, best.OldMAC)]
			apartNow := isMacMutexApart(mfLatest, newMAC, best.OldMAC, nowU)
			npLatest := mfLatest.Profiles[newMAC]
			opLatest := mfLatest.Profiles[best.OldMAC]
			macMergeMu.Unlock()
			alLatest := loadMACAliases(s.hncDir)
			_, newGone := alLatest[newMAC]
			_, oldGone := alLatest[best.OldMAC]
			blBlocked := blLatest[strings.ToLower(best.OldMAC)] &&
				!rmacHasMatchedRealHostname(npLatest, opLatest, devLatest[newMAC], devLatest[best.OldMAC])

			latest := mfLatest.Suggestions[newMAC]
			stale := s.draining.Load() || !stLatest.canAutoMigrate(newMAC, best.OldMAC) ||
				(rulesErr != nil && !os.IsNotExist(rulesErr)) || rmacLiveIP(devLatest[newMAC], nowU) == "" || rmacLiveIP(devLatest[best.OldMAC], nowU) != "" ||
				len(latest) == 0 || latest[0].OldMAC != best.OldMAC || latest[0].Score != best.Score
			var err error
			partial := false
			if stale || !polLatest.AutoInherit || best.Score < polLatest.AutoInheritScore || disNow || apartNow || newGone || oldGone || blBlocked {
				err = errors.New("stale auto-inherit candidate")
			} else {
				var res *mergeResult
				// 自动匹配不代表用户同意覆盖冲突项。force 仅限手动确认。
				res, err = s.deviceMerge(best.OldMAC, newMAC, false, now)
				if err == nil {
					rmacMu.Lock()
					st := loadRMACState(s.hncDir)
					st.AutoInherited[newMAC] = rmacAutoInheritRec{
						OldMAC:  best.OldMAC,
						OldName: oldName,
						Score:   best.Score,
						Ts:      nowU,
					}
					partial = saveRMACStateAt(s.hncDir, st, nowU) != nil || len(res.Warnings) > 0
					rmacMu.Unlock()
				}
			}
			s.actionMu.Unlock()

			if err == nil {
				aliases[best.OldMAC] = newMAC
				detail := fmt.Sprintf("设备更换随机 MAC 后已自动继承「%s」(置信度 %d)", oldName, best.Score)
				if partial {
					detail += "，部分设置待核验"
				}
				cfg := alert.NewConfig(s.hncDir)
				if alert.LoadConfig(cfg.AlertsConfigPath).Enabled {
					_ = alert.Append(cfg.AlertsJSONLPath, alert.Alert{
						ID:     "rmac_auto_inherit_" + strings.ReplaceAll(newMAC, ":", ""),
						Ts:     nowU,
						Kind:   "mac_merge_auto",
						MAC:    newMAC,
						Detail: detail,
					})
				}
			}
		}
	}

	// 2. 离线短命无规则随机 MAC 邻居清理(仅按离线随机 MAC 曾绑定的具体空闲 IP 单条删除, 严禁整口 flush 误伤在线设备 IPv6 邻居)
	ruleDevs, _ := rulesSnap["devices"].(map[string]interface{})
	gcSec := int64(pol.EphemeralGCMinutes) * 60
	toFlush := map[string]int64{}
	rmacMu.Lock()
	flushed := rmacFlushedLS[s.hncDir]
	if flushed != nil {
		for mac := range flushed {
			if _, exists := lastSeenMap[mac]; !exists || onlineIP[mac] != "" {
				delete(flushed, mac)
			}
		}
	}
	for mac, ls := range lastSeenMap {
		if onlineIP[mac] != "" || !isRandomizedMAC(mac) || isSimMACPrefix(mac) {
			continue
		}
		if names[mac] != "" || blSet[mac] || (ruleDevs != nil && ruleDevs[mac] != nil) {
			continue
		}
		if ls > 0 && nowU-ls >= gcSec {
			if flushed == nil || flushed[mac] != ls {
				toFlush[mac] = ls
			}
		}
	}
	rmacMu.Unlock()
	if len(toFlush) > 0 {
		if ap := s.currentHotspotIface(); ap != "" {
			gwIP := ifaceIPv4(ap)
			delIPSet := map[string]bool{}
			var delIPs []string
			for mac := range toFlush {
				for _, candIP := range offlineIPs[mac] {
					if candIP == "" || candIP == gwIP || onlineIPSet[candIP] || delIPSet[candIP] {
						continue
					}
					if !rmacValidCleanIP(candIP) {
						continue
					}
					delIPSet[candIP] = true
					delIPs = append(delIPs, candIP)
				}
			}
			sort.Strings(delIPs)
			if len(delIPs) > 16 {
				delIPs = delIPs[:16]
			}
			for _, targetIP := range delIPs {
				rmacExecNeighDel(targetIP, ap)
			}
			rmacMu.Lock()
			if rmacFlushedLS[s.hncDir] == nil {
				rmacFlushedLS[s.hncDir] = map[string]int64{}
			}
			for mac, ls := range toFlush {
				rmacFlushedLS[s.hncDir][mac] = ls
			}
			rmacMu.Unlock()
		}
	}
}

var rmacExecNeighDel = func(ipStr, iface string) {
	_, _ = calRunCmd(2*time.Second, "ip", "neigh", "del", ipStr, "dev", iface)
}

func actionRMACPolicySet(s *server, p map[string]string) actionResp {
	cur, err := checkedRMACPolicy(s.hncDir)
	if err != nil {
		return actionResp{Error: "read failed", Detail: err.Error()}
	}
	if v, ok := p["auto_inherit"]; ok && strings.TrimSpace(v) != "" {
		b, valid := parseBoolStr(v)
		if !valid {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid auto_inherit"}
		}
		cur.AutoInherit = b
	}
	if v := strings.TrimSpace(p["auto_inherit_score"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 65 || n > 100 {
			return actionResp{OK: false, Error: "bad params", Detail: "auto_inherit_score must be 65..100"}
		}
		cur.AutoInheritScore = n
	}
	if v := strings.TrimSpace(p["ephemeral_gc_minutes"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 5 || n > 1440 {
			return actionResp{OK: false, Error: "bad params", Detail: "ephemeral_gc_minutes must be 5..1440"}
		}
		cur.EphemeralGCMinutes = n
	}
	if v, ok := p["client_isolation"]; ok && strings.TrimSpace(v) != "" {
		b, valid := parseBoolStr(v)
		if !valid {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid client_isolation"}
		}
		cur.ClientIsolation = b
		if err := rulesStore.SetTop(s.hncDir, "client_isolation_enabled", b); err != nil {
			return actionResp{OK: false, Error: "write failed", Detail: strings.TrimSpace(err.Error())}
		}
		rulesStore.Invalidate(s.hncDir)
		if ap := s.currentHotspotIface(); ap != "" {
			if st, err := os.Stat(filepath.Join(s.hncDir, "bin", "iptables_manager.sh")); err == nil && !st.IsDir() {
				if rc, out := runBin(s.hncDir, "iptables_manager.sh", "set_isolation", ap, map[bool]string{true: "on", false: "off"}[b]); rc != 0 {
					return actionResp{OK: false, Error: "apply failed", Detail: lastLine(strings.TrimSpace(out))}
				}
			}
		}
	}
	cur = normalizeRMACPolicy(cur)
	if err := saveRMACPolicy(s.hncDir, cur); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	s.triggerRMACReconcileAsync()
	return actionResp{OK: true, Detail: "rmac policy saved"}
}

// actionRMACTrust 保留兼容入口(幂等标记为已知设备)
func actionRMACTrust(s *server, p map[string]string) actionResp {
	mac := strings.ToLower(strings.TrimSpace(p["mac"]))
	if !validMAC(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	_ = actionAlertMarkKnown(s.hncDir, map[string]string{"mac": mac})
	return actionResp{OK: true, Detail: "known " + mac}
}

func actionClientIsolationSet(s *server, p map[string]string) actionResp {
	en, ok := parseEnabledParam(p)
	if !ok {
		return actionResp{OK: false, Error: "bad params", Detail: "enabled required"}
	}
	p2 := map[string]string{"client_isolation": map[bool]string{true: "true", false: "false"}[en]}
	return actionRMACPolicySet(s, p2)
}

func (s *server) annotateRMACGuard(rows []map[string]interface{}) {
	var autoInh map[string]interface{}
	if raw, err := s.jsonCache.read(rmacStatePath(s.hncDir)); err == nil {
		if root, ok := raw.(map[string]interface{}); ok {
			autoInh, _ = root["auto_inherited"].(map[string]interface{})
		}
	}
	for _, d := range rows {
		mac := strings.ToLower(asString(d["mac"]))
		if autoInh != nil {
			if rec, ok := autoInh[mac].(map[string]interface{}); ok && rec != nil {
				d["auto_inherited_from"] = asString(rec["old_mac"])
				d["auto_inherited_name"] = asString(rec["old_name"])
				if sc, ok2 := toInt64(rec["score"]); ok2 {
					d["auto_inherited_score"] = sc
				}
			}
		}
	}
}

func rmacBlacklistedMACSet(rulesMap map[string]interface{}) map[string]bool {
	out := map[string]bool{}
	if rulesMap == nil {
		return out
	}
	bl, _ := rulesMap["blacklist"].([]interface{})
	for _, item := range bl {
		if m := strings.ToLower(strings.TrimSpace(asString(item))); m != "" {
			out[m] = true
		}
	}
	return out
}

func rmacCollectRealNonJunkHostnames(p *macProfile, devRaw interface{}) []string {
	var out []string
	add := func(raw string) {
		h := strings.TrimSpace(raw)
		if h == "" || isJunkHostname(h) || isGenericHostname(h) {
			return
		}
		for _, prev := range out {
			if strings.EqualFold(prev, h) {
				return
			}
		}
		out = append(out, h)
	}
	if p != nil {
		add(p.DHCPName)
		add(p.MDNSName)
	}
	if dm, ok := devRaw.(map[string]interface{}); ok && dm != nil {
		if !strings.EqualFold(strings.TrimSpace(asString(dm["hostname_src"])), "manual") {
			add(asString(dm["hostname"]))
		}
	}
	return out
}

func rmacHasMatchedRealHostname(np, op *macProfile, newDevRaw, oldDevRaw interface{}) bool {
	newNames := rmacCollectRealNonJunkHostnames(np, newDevRaw)
	if len(newNames) == 0 {
		return false
	}
	oldNames := rmacCollectRealNonJunkHostnames(op, oldDevRaw)
	for _, nh := range newNames {
		for _, oh := range oldNames {
			if strings.EqualFold(nh, oh) {
				return true
			}
		}
	}
	return false
}

func rmacValidCleanIP(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" || strings.ContainsAny(s, " \t\r\n%/") {
		return false
	}
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast()
}
