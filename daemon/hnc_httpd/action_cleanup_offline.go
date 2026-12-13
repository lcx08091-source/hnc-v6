package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// 清理可能先撤销内核规则，再提交配置。每台都应预留完整的脚本时限，
// 不用批次所剩的几秒启动下一次撤销。另给锁等待和 HTTP 回执留出余量。
const (
	offlineDeviceBudget = 30 * time.Second
	offlineBatchBudget  = 2 * offlineDeviceBudget
)

// 确认值对应整份已显示的规则。重启即失效，不向网页返回可能含口令的配置的裸摘要。
var offlineRevisionKey = []byte(rand.Text())

func offlineRevision(data []byte) string {
	h := hmac.New(sha256.New, offlineRevisionKey)
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

type offlineCleanupResult struct {
	OK           bool     `json:"ok"`
	Removed      int      `json:"removed"`
	Hidden       []string `json:"hidden"`
	RulesRemoved int      `json:"rules_removed"`
	Kept         int      `json:"kept_with_rules"`
	Online       int      `json:"skipped_online"`
	Protected    int      `json:"protected"`
}

func offlineFailure(reason, detail string) actionResp {
	return actionResp{Status: actionStatusFailed, Error: reason, Detail: detail}.withStep("cleanup", actionStepFailed)
}

func (r offlineCleanupResult) incomplete(reason string) actionResp {
	msg := fmt.Sprintf("已核实撤销 %d 条规则，%s。请刷新后核对剩余设备", r.RulesRemoved, reason)
	return actionResp{Status: actionStatusPartial, Error: "cleanup incomplete", Detail: msg}.withStep("cleanup", actionStepPartial)
}

// 只接受当前页面明确列出的真实设备。未带确认信息的旧版操作一律拒绝。
func offlineTargets(p map[string]string) ([]string, bool) {
	if _, err := hex.DecodeString(p["revision"]); len(p["revision"]) != 64 || err != nil {
		return nil, false
	}
	switch p["include_rules"] {
	case "", "0", "false", "1", "true":
	default:
		return nil, false
	}
	list := strings.Split(p["targets"], ",")
	if len(list) > 128 {
		return nil, false
	}
	seen := map[string]bool{}
	for i, v := range list {
		mac := strings.ToLower(v)
		if mac == "" || normalizeMAC(mac) != mac || seen[mac] || protectedSpecialMACs[mac] || strings.HasPrefix(mac, simMACPrefix) {
			return nil, false
		}
		list[i] = mac
		seen[mac] = true
	}
	return list, true
}

// 保存原始数字和字段，不补默认值。修改前后比较整份文件，只允许目标行消失。
type offlineRules struct {
	root, devices    map[string]any
	keys             map[string]string
	digest, revision string
}

func readOfflineRules(dir string) (offlineRules, bool) {
	var rules offlineRules
	b, err := readStatusFile(filepath.Join(dir, "data", billingRules), controlRulesMaxBytes)
	if err != nil || !jsontext.Value(b).IsValid() {
		return rules, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&rules.root) != nil || !ruleSnapshotAvailable(rules.root) {
		return rules, false
	}
	rules.devices, _ = rules.root["devices"].(map[string]any)
	if rules.devices == nil {
		return rules, false
	}
	rules.keys = make(map[string]string, len(rules.devices))
	for key := range rules.devices {
		mac := strings.ToLower(key)
		if mac == "" || normalizeMAC(mac) != mac || rules.keys[mac] != "" {
			return rules, false
		}
		rules.keys[mac] = key
	}
	rules.revision = offlineRevision(b)
	rules.digest = fmt.Sprintf("%x", sha256.Sum256(b))
	return rules, true
}

// 任何有效列表项、关联策略或不可解释的控制字段均不能随设备行消失。
// 看门狗的真实设备表是一张在线观测表，status 只表示放行或封禁。
func (s *server) offlineProtected(r offlineRules) (map[string]bool, bool) {
	set := map[string]bool{}
	for _, k := range []string{"blacklist", "whitelist"} {
		v, found := r.root[k]
		if !found {
			continue
		}
		a, ok := v.([]any)
		if !ok {
			return nil, false
		}
		for _, x := range a {
			mac := normalizeMAC(asString(x))
			if mac == "" {
				return nil, false
			}
			set[mac] = true
		}
	}
	raw, err := readStatusFile(filepath.Join(s.hncDir, "data", "limit_policies.json"), 1<<20)
	if err == nil {
		if !jsontext.Value(raw).IsValid() {
			return nil, false
		}
		policies, e := decodePolicyFile(raw)
		if e != nil {
			return nil, false
		}
		for mac := range policies {
			set[mac] = true
		}
	} else if !os.IsNotExist(err) {
		return nil, false
	}
	apps, err := readAppLimits(s.hncDir)
	if err != nil {
		return nil, false
	}
	for _, a := range apps.Items {
		set[a.MAC] = true
	}
	src, err := s.readConnSources(lastFilterSync(s.hncDir, connSyncFile))
	if err != nil {
		return nil, false
	}
	for _, a := range src.apps.TimeLimits {
		set[normalizeMAC(a.MAC)] = true
	}
	for _, a := range src.apps.CategoryBlocks {
		set[normalizeMAC(a.MAC)] = true
	}
	for _, a := range src.blocks.Items {
		set[normalizeMAC(a.MAC)] = true
	}
	if c := s.limitCtl; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.fileIssue != "" {
			return nil, false
		}
		for mac := range c.policies {
			set[mac] = true
		}
		for mac, state := range c.st.Devices {
			if state.pendingOverride() {
				set[mac] = true
			}
		}
	}
	return set, true
}

func offlineSimpleRule(row map[string]any) bool {
	var mark int64
	hasRate := false
	for key, v := range row {
		switch key {
		case "ip":
			if ip, ok := v.(string); !ok || !validLimitDeviceIPv4(ip) {
				return false
			}
		// 关闭弱网及移出黑名单后，旧写者仍可留下明确为空的附属字段。
		case "delay_apply_mode":
			if v != "none" {
				return false
			}
		case "blocked_ip":
			if v != "" {
				return false
			}
		case "last_seen_persist":
			t, ok := v.(json.Number)
			if !ok || len(t) != 10 || displayedRuleTime(t, time.Now().Unix()) == 0 {
				return false
			}
		case "mark_id":
			n, ok := v.(json.Number)
			if !ok {
				return false
			}
			id, err := n.Int64()
			if err != nil || id < 0 || id > 99 {
				return false
			}
			mark = id
		case "down_mbps", "up_mbps":
			if _, ok := v.(json.Number); !ok {
				return false
			}
			value, ok := storedLimitRate(v)
			if !ok {
				return false
			}
			hasRate = hasRate || value != "0"
		case "limit_enabled":
			if _, ok := v.(bool); !ok {
				return false
			}
		case "delay_enabled", "app_qos", "whitelist", "sqm_enabled", "limit_pending_sync", "delay_pending_sync", "sqm_pending_sync":
			if v != false {
				return false
			}
		case "delay_ms", "jitter_ms", "loss_pct", "limit_target_up_mbps":
			n, ok := v.(json.Number)
			if !ok {
				return false
			}
			if f, err := n.Float64(); err != nil || f != 0 {
				return false
			}
		default:
			return false
		}
	}
	// 开关与已存目标不一致时，保留整行供恢复。旧版没有开关时沿用有效槽位和速率。
	if enabled, ok := row["limit_enabled"].(bool); ok && enabled != hasRate {
		return false
	}
	return !hasRate || mark > 0
}

// 旧版、混装和未完成升级时不能把确认参数传给旧的全量清理入口。
func offlineHelperReady(dir string) bool {
	b, err := readStatusFile(filepath.Join(dir, "bin", "cleanup_offline_devices.sh"), 64<<10)
	return err == nil && bytes.HasPrefix(b, []byte("#!/system/bin/sh\n# HNC-OFFLINE-V1\n"))
}

func (s *server) actionCleanupOfflineDevices(p map[string]string) actionResp {
	targets, ok := offlineTargets(p)
	if !ok {
		return offlineFailure("bad params", "清理范围或确认信息无效，请重新打开设备页")
	}
	include := p["include_rules"] == "1" || p["include_rules"] == "true"
	if include && s.simOn() {
		return offlineFailure("conflict", "模拟状态下不能撤销真实规则")
	}
	r, ok := readOfflineRules(s.hncDir)
	if !ok {
		return offlineFailure("read failed", "规则不可读，请检查配置并刷新")
	}
	if r.revision != p["revision"] {
		return offlineFailure("conflict", "规则已更新，请重新确认")
	}
	protected, ok := s.offlineProtected(r)
	if !ok {
		return offlineFailure("read failed", "设备策略暂不可读，请修复或刷新后重试")
	}
	_, view := s.buildDevicesPayload()
	if view["rules_available"] != true || view["devices_available"] != true || view["cleanup_revision"] != r.revision {
		return offlineFailure("conflict", "设备或规则快照已变化，请重新确认")
	}
	rows := map[string]map[string]any{}
	for _, d := range view["devices"].([]map[string]any) {
		mac := normalizeMAC(asString(d["mac"]))
		if mac == "" || rows[mac] != nil {
			return offlineFailure("read failed", "设备记录不唯一，请刷新后核实")
		}
		rows[mac] = d
	}
	res := offlineCleanupResult{Hidden: []string{}}
	var clear []string
	for _, mac := range targets {
		row := rows[mac]
		if row == nil || row["sim"] == true {
			return offlineFailure("conflict", "所选设备已变化，请刷新后重新确认")
		}
		key := r.keys[mac]
		switch {
		case row["online"] != false:
			res.Online++
		case protected[mac] || row["quota"] != nil || row["schedule"] != nil || row["status"] != "allowed":
			res.Protected++
		case key == "":
			res.Hidden = append(res.Hidden, mac)
		case !include:
			res.Kept++
		case key != mac || !offlineSimpleRule(r.devices[key].(map[string]any)) || isProtectedMAC(s.hncDir, mac):
			res.Protected++
		default:
			clear = append(clear, mac)
		}
	}
	if len(clear) > 0 {
		if !offlineHelperReady(s.hncDir) || hotspotExplicitlyInactive(s.hncDir) {
			return offlineFailure("conflict", "请确认已开启热点且模块脚本完整")
		}
		parent, done := httpCommands.acquire()
		defer done()
		ctx, cancel := context.WithTimeout(parent, offlineBatchBudget)
		defer cancel()
		deadline, _ := ctx.Deadline()
		for _, mac := range clear {
			if res.RulesRemoved >= 4 {
				return res.incomplete("达到本批处理上限")
			}
			if ctx.Err() == context.Canceled {
				return res.incomplete("操作已取消，未开始下一台")
			}
			if time.Until(deadline) < offlineDeviceBudget {
				return res.incomplete("本批剩余时间不足，未开始下一台")
			}
			rc, out := runBinContext(ctx, s.hncDir, "cleanup_offline_devices.sh", "--confirmed-offline-v1", r.digest, mac)
			rulesStore.Invalidate(s.hncDir)
			invalidateJSONCaches(filepath.Join(s.hncDir, "data", billingRules))
			after, valid := readOfflineRules(s.hncDir)
			delete(r.devices, mac)
			if rc != 0 || strings.TrimSpace(out) != "HNC_OFFLINE_REMOVED="+mac || !valid || !reflect.DeepEqual(r.root, after.root) {
				log.Printf("offline cleanup not verified, rc=%d", rc)
				switch rc {
				case 124:
					return res.incomplete("单台撤销超时，可能已部分执行，请核对设备限速和健康页")
				case 125:
					return res.incomplete("撤销中途取消，可能已部分执行，请核对设备限速和健康页")
				}
				return res.incomplete("未能确认本次撤销，请核对设备、网络及配置")
			}
			r = after
			res.Hidden = append(res.Hidden, mac)
			res.RulesRemoved++
		}
	}
	res.OK = true
	res.Removed = len(res.Hidden)
	result, err := json.Marshal(res)
	if err != nil {
		return res.incomplete("回执生成失败")
	}
	return actionResp{OK: true, Status: actionStatusVerified, Detail: string(result)}.withStep("cleanup", actionStepVerified)
}
