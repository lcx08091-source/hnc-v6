package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// rules.json 是看门狗实际读取的隔离开关。rmac_policy.json 保留兼容镜像。
// 锁序 actionMu → rmacPolicyMu → rulesStore.mu → JSON 跨进程锁，不持锁等待防火墙。
var rmacPolicyMu sync.RWMutex

const isolationKey = "client_isolation_enabled"
const isolationSyncFile = "client_isolation.sync"

func isolationFlag(root map[string]any) (bool, bool) {
	v, ok := root[isolationKey]
	if !ok {
		return false, true
	}
	switch v := v.(type) {
	case bool:
		return v, true
	case string:
		return v == "true", v == "true" || v == "false"
	case json.Number:
		return v == "1", v == "0" || v == "1"
	case float64: // 只读 JSON 缓存使用 float64
		return v == 1, v == 0 || v == 1
	}
	return false, false
}

// 未安装时使用老默认值。损坏或本次运行中丢失时禁止无感继承。
func readRMACFile(dir string, known bool) (rmacPolicy, []byte, error) {
	raw, err := filterConfigBytes(dir, rmacPolicyPath(dir), known)
	if raw == nil && err == nil {
		return defaultRMACPolicy(), nil, nil
	}
	var p rmacPolicy
	if err == nil {
		p, err = decodeRMACPolicy(raw)
	}
	if err != nil {
		def := defaultRMACPolicy()
		def.AutoInherit = false
		return def, nil, errors.New("随机 MAC 策略读取失败，已暂停自动继承")
	}
	return p, raw, nil
}

var rmacPolicyFields = []string{"auto_inherit", "auto_inherit_score", "client_isolation", "ephemeral_gc_minutes"}

func decodeRMACPolicy(raw []byte) (rmacPolicy, error) {
	var p *rmacPolicy
	if json.Unmarshal(raw, &p) != nil || p == nil {
		return rmacPolicy{}, errors.New("随机 MAC 策略无效")
	}
	if p.AutoInherit && p.AutoInheritScore != 0 && (p.AutoInheritScore < 65 || p.AutoInheritScore > 100) {
		return rmacPolicy{}, errors.New("自动继承分值 auto_inherit_score 无效")
	}
	return normalizeRMACPolicy(*p), nil
}

func (s *server) readRMACLocked() (rmacPolicy, []byte, error) {
	p, raw, err := readRMACFile(s.hncDir, s.filterSeen.Load()&seenRMACPolicy != 0)
	if raw != nil {
		s.filterSeen.Or(seenRMACPolicy)
	}
	return p, raw, err
}

func (s *server) readRMACPolicy() (rmacPolicy, []byte, error) {
	rmacPolicyMu.RLock()
	defer rmacPolicyMu.RUnlock()
	return s.readRMACLocked()
}

func (s *server) readRMACConfig() (map[string]any, rmacPolicy, error, error) {
	rmacPolicyMu.RLock()
	defer rmacPolicyMu.RUnlock()
	root, err := readControlRules(s.hncDir, nil)
	p, _, pErr := s.readRMACLocked()
	return root, p, pErr, err
}

// 保留早期版本和后续版本的未知键，不把未展开的字段丢掉。
func encodeRMACPolicy(before []byte, p rmacPolicy) ([]byte, error) {
	m := map[string]json.RawMessage{}
	if before != nil {
		if err := json.Unmarshal(before, &m); err != nil || m == nil {
			return nil, errors.New("随机 MAC 设置损坏")
		}
	}
	if err := replacePolicyFields(m, rmacPolicyFields, p); err != nil {
		return nil, errors.New("随机 MAC 策略编码失败")
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if len(b) >= v6BackupMaxSingleFile {
		return nil, errors.New("随机 MAC 配置过大")
	}
	return append(b, '\n'), err
}

func (s *server) commitRMACPolicy(before []byte, p rmacPolicy, touchIsolation bool) (rmacPolicy, actionResp) {
	rmacPolicyMu.Lock()
	defer rmacPolicyMu.Unlock()
	dir := s.hncDir
	fail := func(reason string) (rmacPolicy, actionResp) {
		return p, filterRejected("write failed", reason)
	}
	// 历史 JSON 桥接由脚本自行加锁，不允许带着同一把锁调用。
	delegate := touchIsolation && shouldDelegateJSONSetStub(dir)
	rulesStore.mu.Lock()
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		rulesStore.mu.Unlock()
		return fail("配置正在使用，未保存")
	}
	release := sync.OnceFunc(func() { unlock(); rulesStore.mu.Unlock() })
	defer release()
	cur, raw, err := s.readRMACLocked()
	if err != nil || !bytes.Equal(raw, before) {
		return fail("随机 MAC 策略已变化，未覆盖")
	}
	root, err := readControlRules(dir, nil)
	if os.IsNotExist(err) {
		root = defaultRulesRoot()
	} else if err != nil {
		return fail("设备控制配置不可读，未保存")
	}
	old, valid := isolationFlag(root)
	if !valid {
		return fail("隔离开关格式无效，未保存")
	}
	if !touchIsolation {
		p.ClientIsolation = old
	}
	b, err := encodeRMACPolicy(raw, p)
	if err != nil {
		return fail(err.Error())
	}
	dataDir := filepath.Join(dir, "data")
	if err = os.MkdirAll(dataDir, 0700); err != nil {
		return fail("无法创建配置目录")
	}
	if delegate {
		// 兼容旧脚本路径。先发布镜像，脚本未提交时只撤回自己写的版本。
		snap, err := mergeSnapshot(rmacPolicyPath(dir))
		if err != nil {
			return fail("无法保存随机 MAC 原件")
		}
		if err = commitFilterConfig(dir, rmacPolicyPath(dir), raw, b); err != nil {
			return fail("随机 MAC 策略保存失败")
		}
		release()
		werr := rulesStore.SetTop(dir, isolationKey, p.ClientIsolation)
		after, rerr := readControlRules(dir, nil)
		if os.IsNotExist(rerr) {
			after = defaultRulesRoot()
			rerr = nil
		}
		now, valid := isolationFlag(after)
		if rerr != nil || !valid || now != p.ClientIsolation || werr != nil {
			if rerr == nil && valid && old == now && (mergeWrite{before: snap, written: b}).undo(dir) == nil {
				return fail("隔离配置写入失败，已恢复原策略")
			}
			return p, filterReadbackFailed("隔离设置写入结果未确认，请重新读取", false)
		}
	} else if !touchIsolation || old == p.ClientIsolation && root[isolationKey] != nil {
		if cur != p || raw == nil {
			if err = commitFilterConfig(dir, rmacPolicyPath(dir), raw, b); err != nil {
				return fail("随机 MAC 策略保存失败")
			}
		}
	} else {
		// 与备份恢复使用同一套双文件提交协议。断电后 pending 在启动前回滚；
		// 读者绝不能把切换过程中的新镜像和旧系统开关拼接成正常状态。
		root[isolationKey] = p.ClientIsolation
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err = enc.Encode(root); err != nil || buf.Len() > controlRulesMaxBytes {
			return fail("设备控制策略无法编码")
		}
		if err = checkRulesWriteTarget(dir); err != nil {
			return fail("配置当前不可写")
		}
		if _, err = os.Lstat(filepath.Join(dataDir, backupTxnDir)); !os.IsNotExist(err) {
			return fail("存在未结束的配置事务，未提交")
		}
		items, err := stageBackupTransaction(dataDir, map[string][]byte{"rmac_policy.json": b, "rules.json": buf.Bytes()})
		if err == nil {
			err = commitBackupLocked(dataDir, items)
		}
		if err != nil {
			if checkConfigWriteTarget(dir) != nil {
				return p, filterReadbackFailed("配置恢复未完成，请检查恢复事务", false)
			}
			return fail("隔离与随机 MAC 配置未能共同提交")
		}
		rulesStore.cachedSnapshot = nil
		rulesStore.cachedPath = ""
		rulesStore.observePath(rulesFilePath(dir))
		rulesStore.atomicWrites.Add(1)
		invalidateJSONCaches(rulesFilePath(dir))
		rulesStore.writeGoodBackupLocked(dir, rulesFilePath(dir), buf.Bytes())
	}
	invalidateJSONCaches(rmacPolicyPath(dir))
	got, _, err := s.readRMACLocked()
	updated, rerr := readControlRules(dir, nil)
	if os.IsNotExist(rerr) && !touchIsolation {
		updated = defaultRulesRoot()
		rerr = nil
	}
	match, valid := isolationFlag(updated)
	if err != nil || got != p || rerr != nil || !valid || match != p.ClientIsolation {
		return p, filterReadbackFailed("随机 MAC 与隔离配置读回不匹配", false)
	}
	return p, actionResp{OK: true, Status: actionStatusVerified, Detail: "随机 MAC 策略已保存"}.withStep("config", actionStepVerified).withStep("firewall", actionStepNotApplicable)
}

func isolationGoal(dir string, on bool) filterSync {
	iface := readHotspotIfaceName(dir)
	return filterSync{Iface: iface, Source: strconv.FormatBool(on), Target: filterDigest([]byte(iface), []byte(strconv.FormatBool(on)))}
}

func clientIsolationStatus(dir string, on, valid bool) string {
	if !valid {
		return "unavailable"
	}
	v := lastFilterSync(dir, isolationSyncFile)
	if v.Target == "" {
		return actionStepUnknown
	}
	if v.Target != isolationGoal(dir, on).Target {
		return actionStepPending
	}
	switch v.State {
	case actionStepPending, actionStepPartial, actionStepFailed, actionStepVerified:
		return v.State
	}
	return actionStepUnknown
}

func (s *server) applyClientIsolation(on bool) actionResp {
	dir := s.hncDir
	v := isolationGoal(dir, on)
	prev := lastFilterSync(dir, isolationSyncFile)
	v.State = actionStepPending
	v.At = time.Now().Unix()
	if prev.Target == v.Target {
		v.Attempts = min(32, prev.Attempts) + 1
	} else {
		v.Attempts = 1
	}
	if err := v.store(dir, isolationSyncFile); err != nil {
		return filterResult("sync record failed", 14, "隔离设置已保存，无法保存补挂记录", false, false)
	}
	if v.Iface == "" {
		return filterResult("isolation pending", 0, "隔离设置已保存，等待热点开启后同步", true, true)
	}
	rc, out := runBin(dir, "iptables_manager.sh", "set_isolation", v.Iface, map[bool]string{true: "on", false: "off"}[on])
	current, err := readControlRules(dir, nil)
	actual, valid := isolationFlag(current)
	if err != nil || !valid || actual != on {
		return v.finish(dir, isolationSyncFile, filterReadbackFailed("隔离配置在同步期间发生变化", true))
	}
	if v.Iface != readHotspotIfaceName(dir) {
		return v.finish(dir, isolationSyncFile, filterResult("isolation changed", 0, "热点接口变化，隔离设置待重新核验", false, false))
	}
	f := parseFilterReceipt(out, "ISOLATION")
	verified := !on && rc == 0 && len(f) == 1 && f["ISOLATION"] == "off" ||
		on && rc == 0 && len(f) == 2 && f["ISOLATION"] == "on" && f["iface"] == v.Iface ||
		on && rc == 8 && len(f) == 2 && f["ISOLATION"] == "partial" && f["ipv6_filter"] == "unsupported"
	if !verified {
		out = "隔离设置已保存，防火墙未能核验"
	} else {
		out = lastLine(strings.TrimSpace(out))
	}
	return v.finish(dir, isolationSyncFile, filterResult("isolation sync failed", rc, out, verified, false))
}

// 与前面的连接封锁同步分别抢占，已有前台写入时留给下一轮。未启用热点
// 不启动同步；已核实同接口不再反复下发，能力降级或失败按现有冷却策略重试。
func (s *server) retryClientIsolation(now time.Time) {
	dir := s.hncDir
	if s.draining.Load() {
		return
	}
	iface := readHotspotIfaceName(dir)
	if iface == "" {
		return
	}
	// 应用采样的热路径只用缓存做排除。绝不依据缓存下发，拿到动作锁后再读当前磁盘和接口。
	if raw, err := s.jsonCache.read(rulesFilePath(dir)); err == nil {
		root, _ := raw.(map[string]any)
		if root[isolationKey] == nil {
			return
		}
		on, valid := isolationFlag(root)
		prev := lastFilterSync(dir, isolationSyncFile)
		if valid && prev.Iface == iface && prev.Source == strconv.FormatBool(on) &&
			prev.Target == filterDigest([]byte(iface), []byte(prev.Source)) && (prev.State == actionStepVerified || prev.cooling(now)) {
			return
		}
	}
	if !s.actionMu.TryLock() {
		return
	}
	defer s.actionMu.Unlock()
	if s.draining.Load() {
		return
	}
	root, err := readControlRules(dir, nil)
	on, valid := isolationFlag(root)
	if err != nil || !valid || root[isolationKey] == nil {
		return
	}
	goal := isolationGoal(dir, on)
	if goal.Iface == "" {
		return
	}
	prev := lastFilterSync(dir, isolationSyncFile)
	if prev.Target == goal.Target && (prev.State == actionStepVerified || prev.cooling(now)) {
		return
	}
	s.applyClientIsolation(on)
}
