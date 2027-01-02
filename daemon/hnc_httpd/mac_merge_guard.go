package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hnc.io/dpid/alert"
)

// 别名表是提交点，归档包含可写回的原始设备规则。解析失败、特殊文件或
// 设备不匹配都不得降级成“无快照旧版”，更不能把其他设备的历史覆盖到当前 MAC。
const mergeSnapshotMax = 8 << 20

func mergeSnapshot(path string) (fileSnap, error) {
	b, mode, err := readBackupRegular(path, mergeSnapshotMax)
	if os.IsNotExist(err) {
		return fileSnap{path: path}, nil
	}
	if err != nil {
		return fileSnap{}, err
	}
	return fileSnap{path: path, data: b, existed: true, mode: mode.Perm()}, nil
}

func optionalMergeObject(path string, dst any) error {
	b, _, err := readBackupRegular(path, mergeSnapshotMax)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if b = bytes.TrimSpace(b); len(b) == 0 || b[0] != '{' || json.Unmarshal(b, dst) != nil {
		return fmt.Errorf("%s 格式损坏，已保留原件", filepath.Base(path))
	}
	return nil
}

// 后台的自动继承和自动拆分不经过 HTTP 参数检查，与手动入口同样保护主机和模拟设备。
func canMigrateMACs(dir, from, to string) bool {
	return normalizeMAC(from) == from && from != "" && normalizeMAC(to) == to && to != "" && from != to &&
		!isSimMACPrefix(from) && !isSimMACPrefix(to) && !isProtectedMAC(dir, from) && !isProtectedMAC(dir, to)
}

func checkArchivedDevice(mac string, snap macDeviceSnap) error {
	r := snap.Rule
	bad := errors.New("归档中含无效或不属本设备的设置")
	if r.DownKbit < 0 || r.UpKbit < 0 || r.DownKbit > maxRateKbit || r.UpKbit > maxRateKbit || r.Limit && r.DownKbit == 0 && r.UpKbit == 0 {
		return bad
	}
	if r.Delay {
		delay, err := parseDelayTarget(fmt.Sprint(r.DelayMs), fmt.Sprint(r.JitterMs), snapToRuleState(r).loss)
		if err != nil || !delay.active() {
			return bad
		}
	}
	if snap.KnownFirstSeen < 0 || snap.KnownMarkedAt < 0 {
		return bad
	}
	if snap.EncdnsPolicy != "" && !validEncdnsPolicy(snap.EncdnsPolicy) {
		return bad
	}
	// 旧 JSON 的零速率预设不占槽，仍需原样归档和恢复。
	appIDs := make(map[string]bool, len(snap.AppLimits))
	for _, item := range snap.AppLimits {
		if item.MAC != mac || !validAppID(item.AppID) || item.DownMbps < 0 || item.DownMbps > 10000 || appIDs[item.AppID] {
			return bad
		}
		appIDs[item.AppID] = true
	}
	for _, item := range snap.TimeLimits {
		if item.MAC != mac || !validCtlID(item.AppID) || item.Minutes < 1 || item.Minutes > appTimeMaxMinutes {
			return bad
		}
	}
	for _, item := range snap.CategoryBlocks {
		if item.MAC != mac || !validCtlID(item.Category) {
			return bad
		}
	}
	for _, item := range snap.ConnBlocks {
		if item.MAC != mac {
			return bad
		}
		if _, r := newConnItem(mac, item.Kind, item.Value, "", true); !r.OK {
			return bad
		}
	}
	if snap.CtlState != nil {
		b, err := json.Marshal(ctlStateFile{Version: 1, Devices: map[string]*ctlDevState{mac: snap.CtlState}})
		if err != nil {
			return err
		}
		if _, err := decodePolicyState(b); err != nil {
			return err
		}
	}
	if snap.LimitPolicy != nil {
		b, err := json.Marshal(policyFile{Version: 1, Devices: map[string]*devicePolicy{mac: snap.LimitPolicy}})
		if err != nil {
			return err
		}
		if _, err := decodePolicyFile(b); err != nil {
			return err
		}
	}
	return nil
}

func readMergeArchivesUnlocked(dir string) (*macMergeArchiveFile, error) {
	f := &macMergeArchiveFile{Version: 1}
	b, _, err := readBackupRegular(macMergeArchivesPath(dir), mergeSnapshotMax)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	var shape struct {
		Version  int `json:"version"`
		Archives []struct {
			From *struct {
				Rule *json.RawMessage `json:"rule"`
			} `json:"from_snap"`
			To *struct {
				Rule *json.RawMessage `json:"rule"`
			} `json:"to_before"`
		} `json:"archives"`
	}
	if json.Unmarshal(b, &shape) != nil || shape.Version != 1 || json.Unmarshal(b, f) != nil {
		return nil, errors.New("mac_merge_archives.json 归档格式损坏")
	}
	for i, a := range f.Archives {
		item := shape.Archives[i]
		if a == nil || !validMAC(a.FromMAC) || !validMAC(a.ToMAC) || a.FromMAC == a.ToMAC || item.From == nil || item.To == nil || item.From.Rule == nil || item.To.Rule == nil {
			return nil, errors.New("mac_merge_archives.json 归档不完整")
		}
		for _, k := range a.RedirectedAliases {
			if !validMAC(k) || k == a.FromMAC || k == a.ToMAC {
				return nil, errors.New("mac_merge_archives.json 别名无效")
			}
		}
		if err := checkArchivedDevice(a.FromMAC, a.FromSnap); err != nil {
			return nil, err
		}
		if err := checkArchivedDevice(a.ToMAC, a.ToBefore); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func checkedArchiveFileUnlocked(dir string, now int64) (*macMergeArchiveFile, error) {
	f, err := readMergeArchivesUnlocked(dir)
	if err != nil {
		return nil, err
	}
	aliases, _, err := checkedAliases(dir, now)
	if err != nil {
		return nil, err
	}
	f.Archives = pruneMacMergeArchivesList(f.Archives, aliases, now)
	return f, nil
}

func checkedArchives(dir string, now int64) (*macMergeArchiveFile, error) {
	macArchiveMu.Lock()
	defer macArchiveMu.Unlock()
	return checkedArchiveFileUnlocked(dir, now)
}

type mergeConfigInputs struct {
	known               map[string]alert.KnownDevice
	src                 connSources
	enc                 encdnsConf
	encRaw              []byte
	nameData, identData []byte
	names               map[string]string
	idents              map[string]map[string]any
}

func (s *server) mergeConfigSnapshot() (mergeConfigInputs, error) {
	dir := s.hncDir
	var x mergeConfigInputs
	var err error
	x.known, err = alert.KnownDevices(alert.NewConfig(dir))
	if err != nil {
		return x, err
	}
	x.src, err = s.readConnSources(lastFilterSync(dir, connSyncFile))
	if err != nil {
		return x, err
	}
	x.enc, x.encRaw, err = s.readEncdns(lastFilterSync(dir, encSyncFile))
	if err != nil {
		return x, err
	}
	x.names = map[string]string{}
	x.idents = map[string]map[string]any{}
	x.nameData, err = filterConfigBytes(dir, filepath.Join(dir, deviceNamesRelPath), false)
	if err != nil {
		return x, errors.New("设备名称配置读取失败")
	}
	if x.nameData != nil {
		x.names, err = decodeDeviceNames(x.nameData)
		if err != nil {
			return x, err
		}
	}
	x.identData, err = filterConfigBytes(dir, identOverridePath(dir), false)
	if err != nil || x.identData != nil && (json.Unmarshal(x.identData, &x.idents) != nil || x.idents == nil) {
		return x, errors.New("设备识别纠正配置读取失败")
	}
	if c := s.limitCtl; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.fileIssue != "" {
			return x, errors.New(c.fileIssue)
		}
		if err = c.checkPolicyWrite(c.policyPath()); err != nil {
			return x, err
		}
		if err = c.checkPolicyWrite(c.statePath()); err != nil {
			return x, err
		}
	}
	return x, nil
}

func mergeCommitted(detail string, warnings []string) actionResp {
	r := actionResp{OK: true, Status: actionStatusApplied, Detail: detail}.withStep("config", actionStepVerified)
	if len(warnings) > 0 {
		r = r.withStatus(actionStatusPartial).withStep("firewall", actionStepPartial)
	}
	return r
}

func mergeFailed(reason, detail string, rollback []string) actionResp {
	if len(rollback) > 0 {
		return actionResp{Error: reason, Status: actionStatusPartial, Detail: detail + "，恢复未核实。" + strings.Join(rollback, " | ")}.
			withStep("config", actionStepUnknown).withStep("rollback", actionStepFailed)
	}
	return actionResp{Error: reason, Status: actionStatusFailed, Detail: detail}.withStep("config", actionStepFailed)
}

// 迁移时复用正常加密 DNS 的配置读回、能力降级与后续重试。跨进程锁只覆盖
// 读改写和读回，不在封锁脚本等待 xtables 时阻塞无关配置写入。
func (s *server) migrateEncdns(expected []byte, now time.Time, edit func(map[string]string), syncRules bool) ([]byte, string, error) {
	encdnsMu.Lock()
	defer encdnsMu.Unlock()
	dir := s.hncDir
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return nil, "", err
	}
	prev := lastFilterSync(dir, encSyncFile)
	c, old, err := s.readEncdns(prev)
	if err != nil || !bytes.Equal(old, expected) {
		unlock()
		if err == nil {
			err = errors.New("加密 DNS 在迁移期间发生变化")
		}
		return nil, "", err
	}
	edit(c.Devices)
	c.Ts = now.Unix()
	b, err := json.Marshal(c)
	if err == nil {
		_, err = decodeEncdns(b)
	}
	if err == nil {
		err = commitFilterConfig(dir, encdnsPath(dir), old, b)
	}
	unlock()
	if err != nil {
		return nil, "", err
	}
	encdnsCountersInvalidate()
	if syncRules {
		r := s.applyEncdnsLocked(c, b, prev)
		if !r.OK || r.Status == actionStatusPendingSync {
			return b, "加密 DNS 已保存，待同步核验", nil
		}
	}
	return b, "", nil
}

func mergeDeviceSettings(mac string, want, obs ruleState, names map[string]string, idents map[string]map[string]any, appLim AppLimitFile, appCtl appControlsFile, cbFile connBlockFile, encCfg encdnsConf, pol *devicePolicy) macDeviceSnap {
	sn := macDeviceSnap{
		Rule:          ruleStateToSnap(want, obs),
		DeviceName:    names[mac],
		IdentOverride: cloneIdentMap(idents[mac]),
		LimitPolicy:   clonePolicy(pol),
		EncdnsPolicy:  encCfg.Devices[mac],
	}
	for _, it := range appLim.Items {
		if it.MAC == mac {
			sn.AppLimits = append(sn.AppLimits, it)
		}
	}
	for _, tl := range appCtl.TimeLimits {
		if tl.MAC == mac {
			sn.TimeLimits = append(sn.TimeLimits, tl)
		}
	}
	for _, cb := range appCtl.CategoryBlocks {
		if cb.MAC == mac {
			sn.CategoryBlocks = append(sn.CategoryBlocks, cb)
		}
	}
	for _, it := range cbFile.Items {
		if it.MAC == mac {
			sn.ConnBlocks = append(sn.ConnBlocks, it)
		}
	}

	return sn
}

// 自动拆分只能恢复仍属本次迁移的设置。摘要仅覆盖两端的手动配置，剔除
// 临时配额、流量账单、设备昵称以外的动态画像及 IP/mark 等可变运行状态。
// 旧归档不含摘要时仍可手动拆分，不用无法验证的新状态覆盖归档。
var errMergeReview = errors.New("设备合并后设置有变化或旧归档无法比对，请手动核对")

func (s *server) mergeFingerprint(a *macMergeArchive, staging bool) (string, error) {
	in, err := s.mergeConfigSnapshot()
	if err != nil {
		return "", err
	}
	limits, err := readAppLimits(s.hncDir)
	if err != nil {
		return "", err
	}
	rules, err := readRuleStates(s.hncDir)
	if err != nil {
		return "", err
	}
	from, to := a.FromMAC, a.ToMAC
	var oldPol, newPol *devicePolicy
	var oldCtl, newCtl *ctlDevState
	if c := s.limitCtl; c != nil {
		c.mu.Lock()
		oldPol = clonePolicy(c.policies[from])
		newPol = clonePolicy(c.policies[to])
		oldCtl = cloneCtlDevState(c.st.Devices[from])
		newCtl = cloneCtlDevState(c.st.Devices[to])
		c.mu.Unlock()
	}
	// 直接编辑文件后控制器尚未 tick 时也应保护新值。仅推进副本。
	var obs map[string]limitObservation
	if !staging && (oldCtl != nil || newCtl != nil) {
		var ok bool
		obs, _, ok = readPolicyRules(s.hncDir)
		if !ok {
			return "", errMergeReview
		}
	}
	settings := func(mac string, pol *devicePolicy, ctl *ctlDevState) macDeviceSnap {
		r := rules[mac]
		if staging {
			r = withBase(r, mergedManualRule(a))
		} else if ctl != nil {
			ctl.observeRule(obs[mac], "")
			r = withBase(r, ctl.Base)
		}
		r.exists = false
		return mergeDeviceSettings(mac, r, r, in.names, in.idents, limits, in.src.apps, in.src.blocks, in.enc, pol)
	}
	target := settings(to, newPol, newCtl)
	old := macDeviceSnap{Rule: macRuleSnap{Loss: "0"}}
	if !staging {
		old = settings(from, oldPol, oldCtl)
	}
	// 自动检测的 first_seen 不代表用户确认。只对比用户是否主动标为已知。
	if in.known[from].MarkedKnownAt > 0 {
		old.KnownMarkedAt = 1
	}
	if in.known[to].MarkedKnownAt > 0 || staging && old.KnownMarkedAt != 0 {
		target.KnownMarkedAt = 1
	}
	b, err := json.Marshal([2]macDeviceSnap{old, target})
	if err != nil {
		return "", err
	}
	return filterDigest([]byte("hnc-device-v1"), b), nil
}

func markMergeForReview(dir string, a *macMergeArchive, now int64) error {
	macArchiveMu.Lock()
	defer macArchiveMu.Unlock()
	f, err := checkedArchiveFileUnlocked(dir, now)
	if err != nil {
		return err
	}
	current := findArchiveInSlice(f.Archives, a.FromMAC, a.ToMAC)
	if current == nil || current.MergedAt != a.MergedAt || current.AutoTarget != a.AutoTarget {
		return errMergeReview
	}
	current.ManualReview = true
	return saveMacMergeArchivesUnlocked(dir, f, now)
}
