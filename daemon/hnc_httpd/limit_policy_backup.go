package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 快照只携带手动规则和策略定义。控制器的中间态、用量和告警去重留在本机。
const backupLocalCtlState = "limit_ctl_state.json"

// projectBackupRules 将自动覆盖还原成手动配置，不修改运行中的规则，也不碰
// 其他设备属性。布尔值仅用于旧包的解释性提示，不参与恢复决策。
func projectBackupRules(hncDir string, rules, definitions []byte) ([]byte, bool, error) {
	if len(rules) == 0 {
		return rules, false, nil
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(rules))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, false, err
	}
	obs, ok := policyObservations(root)
	if !ok {
		return nil, false, errors.New("rules.json: invalid device or blacklist")
	}
	var state ctlStateFile
	raw, _, err := readBackupRegular(filepath.Join(hncDir, "data", backupLocalCtlState), v6BackupMaxBodyBytes)
	if err == nil {
		state, err = decodePolicyState(raw)
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("%s: %w", backupLocalCtlState, err)
	}
	known := true
	if len(definitions) > 0 {
		policies, err := decodePolicyFile(definitions)
		if err != nil {
			return nil, false, fmt.Errorf("limit_policies.json: %w", err)
		}
		for mac := range policies {
			if s := state.Devices[mac]; (s == nil || !s.Adopted) && obs[mac].Rule != (limitRule{}) {
				known = false
			}
		}
	}
	devs, _ := root["devices"].(map[string]any)
	names := make(map[string]string, len(devs))
	for key := range devs {
		names[strings.ToLower(key)] = key
	}
	blacklist, _ := root["blacklist"].([]any)
	for mac, s := range state.Devices {
		if !s.Adopted || limitSkipMAC(mac) {
			continue
		}
		o := obs[mac]
		s.observeRule(o, "")
		if !s.Base.sameLimit(o.manualRule()) {
			key := names[mac]
			if key == "" {
				key = mac
			}
			if devs == nil {
				devs = map[string]any{}
				root["devices"] = devs
			}
			d, _ := devs[key].(map[string]any)
			if d == nil {
				d = map[string]any{}
				devs[key] = d
			}
			d["limit_enabled"] = s.Base.DownKbit > 0 || s.Base.UpKbit > 0
			d["down_mbps"], d["up_mbps"] = kbitToMbps(s.Base.DownKbit), kbitToMbps(s.Base.UpKbit)
			// 只删除属于被替换的临时速率的标记，手动降级/离线预设原样保留。
			delete(d, "limit_pending_sync")
			delete(d, "limit_target_up_mbps")
			delete(d, "limit_apply_mode")
		}
		if o.Rule.Blocked == s.Base.Blocked {
			continue
		}
		if s.Base.Blocked {
			blacklist = append(blacklist, mac)
		} else {
			keep := blacklist[:0]
			for _, entry := range blacklist {
				if !strings.EqualFold(strings.TrimSpace(asString(entry)), mac) {
					keep = append(keep, entry)
				}
			}
			blacklist = keep
		}
		root["blacklist"] = blacklist
	}
	data, err := json.Marshal(root)
	return data, known, err
}

// 旧包无法安全推断临时值的原始配置。恢复时原样保留限制并提示核对。
func backupPolicyWarning(bundle V6BackupBundle) string {
	if bundle.ManualPolicyRules || bundle.Files["rules.json"] == nil || bundle.Files["limit_policies.json"] == nil {
		return ""
	}
	var pf policyFile
	if json.Unmarshal(bundle.Files["limit_policies.json"], &pf) == nil && len(pf.Devices) > 0 {
		return "此备份未注明原手动规则，已保留备份中的限速和封锁。请核对配额、时段结束后是否仍需这些限制。"
	}
	return ""
}

func forgetPolicyOverrides(state *ctlStateFile) bool {
	changed := false
	for _, s := range state.Devices {
		if s.Adopted || s.Applying != nil {
			*s = ctlDevState{Usage: s.Usage, LastSeen: s.LastSeen, AlertedDay: s.AlertedDay, AlertedMonth: s.AlertedMonth}
			changed = true
		}
	}
	return changed
}

// 导入规则即使碰巧与本地时段值相等，也属于新的手动配置。恢复事务同步
// 清除本地旧基线，以免重启后恢复旧值。调用时若有在线控制器，先取其最新用量。
func restoredLocalPolicyState(hncDir string, servers []*server) ([]byte, error) {
	var raw []byte
	var err error
	for _, srv := range servers {
		if srv == nil || srv.limitCtl == nil || srv.hncDir != hncDir {
			continue
		}
		c := srv.limitCtl
		c.mu.Lock()
		if c.stateLoaded {
			raw, err = json.Marshal(c.st)
		}
		c.mu.Unlock()
		if raw != nil || err != nil {
			break
		}
	}
	if raw == nil && err == nil {
		raw, _, err = readBackupRegular(filepath.Join(hncDir, "data", backupLocalCtlState), v6BackupMaxBodyBytes)
	}
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state, err := decodePolicyState(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", backupLocalCtlState, err)
	}
	if !forgetPolicyOverrides(&state) {
		return nil, nil
	}
	return json.Marshal(state)
}
