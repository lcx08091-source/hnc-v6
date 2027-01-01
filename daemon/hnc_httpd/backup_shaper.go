package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"hnc.io/dpid/runfs"
)

// 缺文件表示本次导入不涉及自适应。显式关闭则是需要立即撤销的配置。
func decodeBackupAutorate(raw []byte) (*autorateConfig, error) {
	if raw == nil {
		return nil, nil
	}
	var cfg autorateConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("autorate.json: %w", err)
	}
	// 旧文件可省略参数，但不能把给定的低峰值自动扩成默认峰值。
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil || string(fields["enabled"]) == "null" {
		return nil, errors.New("autorate.json: 自适应配置无效")
	}
	normalized := normalizeAutorateConfig(cfg)
	if fields["down_min_mbps"] != nil && normalized.DownMinMbps != cfg.DownMinMbps ||
		fields["up_min_mbps"] != nil && normalized.UpMinMbps != cfg.UpMinMbps ||
		fields["down_max_mbps"] != nil && normalized.DownMaxMbps != cfg.DownMaxMbps ||
		fields["up_max_mbps"] != nil && normalized.UpMaxMbps != cfg.UpMaxMbps ||
		fields["rtt_delta_ms"] != nil && normalized.RTTDeltaMs != cfg.RTTDeltaMs ||
		cfg.Enabled && (normalized.DownMaxMbps < ArbiterAutoFloorDownMbps || normalized.UpMaxMbps < ArbiterAutoFloorUpMbps) {
		return nil, errors.New("autorate.json: 自适应上下限或 RTT 参数无效")
	}
	return &normalized, nil
}

// 整份替换 rules.json 时在同一写锁内同步兼容缓存。缺失的字段必须回到模式默认值。
func syncRestoredQoS(dir string, raw []byte) error {
	root, err := decodeRulesBytes(raw)
	if err != nil {
		return err
	}
	run := filepath.Join(dir, "run")
	if err := backupDirCheck(run, false); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	mode := normalizeQoSMode(anyToRuleString(root["tc_qos_mode"]))
	var scale string
	if n, ok := explicitQoSScale(root); ok {
		scale = strconv.Itoa(n)
	}
	sync := func(name, value string) error {
		path := filepath.Join(run, name)
		st, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if st != nil && !runfs.ValidRegular(st) {
			return fmt.Errorf("%s 缓存不是普通文件", name)
		}
		if value == "" {
			if st == nil {
				return nil
			}
			return os.Remove(path)
		}
		_, err = runfs.PublishSnapshot(path, []byte(value+"\n"), 0600, st)
		return err
	}
	return errors.Join(sync("tc_qos_mode", mode), sync("tc_qos_scale", scale))
}

// 已提交的备份不再回写配置文件。先废弃旧探测并替换仲裁输入，等其余策略加载后只重放一次。
func (s *server) restoreAutorateInput(cfg autorateConfig, iface string) {
	down, up := cfg.initialTargets(0.6)
	if s.autorate != nil {
		s.autorate.bindServer(s)
		s.autorate.publishConfig(cfg, iface, down, up, false)
	}
	s.shaperArbiter().restoreAutorateIntent(iface, autorateStatus{Enabled: cfg.Enabled, CurDownMbps: down, CurUpMbps: up})
}

func (s *server) replayBackupRoot(iface string, auto *autorateConfig) (err error) {
	arb := s.shaperArbiter()
	if auto != nil && s.autorate != nil {
		c := s.autorate
		defer func() {
			c.mu.Lock()
			if err != nil {
				c.st.ApplyError = err.Error()
			} else if auto.Enabled && iface != "" {
				c.appliedIface, c.appliedDown, c.appliedUp = iface, c.st.CurDownMbps, c.st.CurUpMbps
			}
			c.mu.Unlock()
			c.Poke()
		}()
	}
	if iface == "" {
		arb.ResetForHotspotOff(time.Now())
		if snap := arb.Snapshot(); snap.StaticEnabled || auto != nil && auto.Enabled {
			return errors.New("热点未开启")
		}
		return nil
	}
	snap, err := arb.ReplayAfterRestoreErr(time.Now(), iface)
	if err != nil {
		return err
	}
	if !snap.rootScope.recorded && snap.EffectiveDownKbps == 0 && snap.EffectiveUpKbps == 0 {
		return nil
	}
	if globalShaperIface(s.hncDir) != iface {
		return errors.New("热点接口在恢复时改变")
	}
	if snap.rootScope.incomplete() {
		return errors.New(snap.rootScope.detail())
	}
	if snap.upDeferred {
		return errors.New("全局上行目标待同步")
	}
	if idx, e := resolveIfaceIndexForRestore(iface); e == nil && idx > 0 {
		if mismatch, unavailable := verifyRootShaperReadbackInDir(s.hncDir, iface, idx, snap); mismatch != nil {
			return mismatch
		} else if !unavailable {
			return nil
		}
	}
	// 无法用 Netlink 读回时，仅接受兼容脚本核对双向树后输出的本次目标回执。
	if !snap.rootScope.scriptVerified {
		return errors.New("无法确认根队列已同步")
	}
	return nil
}
