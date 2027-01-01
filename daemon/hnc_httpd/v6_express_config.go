package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"os"
	"sort"
	"time"
)

// 将整组变更和可选的原名单一起校验。省略名单表示不修改，空数组表示清空。
type expressPatch struct {
	Enabled             *bool    `json:"enabled"`
	AutoDetect          *bool    `json:"auto_detect"`
	ForcedMACs          []string `json:"forced_macs"`
	Expected            []string `json:"expected_forced_macs"`
	ManualMACs          []string `json:"manual_macs"`
	BgCeilPct           *int     `json:"bg_ceil_pct"`
	HoldAfterEndSec     *int     `json:"hold_after_end_sec"`
	MaxConcurrentDstIPs *int     `json:"max_concurrent_dst_ips"`
}

const expressConfigLimit = 128 << 10

func expressMACs(raw []string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool)
	for _, x := range raw {
		cm := canonMAC(x)
		if cm == "" {
			return nil, errors.New("设备 MAC 地址无效")
		}
		if !seen[cm] {
			out = append(out, cm)
			seen[cm] = true
		}
	}
	sort.Strings(out)
	return out, nil
}

func parseExpressPatch(raw []byte, disk bool) (expressPatch, error) {
	var p expressPatch
	var fields map[string]json.RawMessage
	if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &fields) != nil || fields == nil || !disk && len(fields) == 0 {
		return p, errors.New("护航配置应为无重复字段的 JSON 对象")
	}
	for key, v := range fields {
		switch key {
		case "enabled", "auto_detect", "forced_macs", "bg_ceil_pct", "hold_after_end_sec", "max_concurrent_dst_ips":
		case "manual_macs", "expected_forced_macs":
			if disk {
				return p, errors.New("配置含请求专用字段")
			}
		default:
			return p, errors.New("未知护航配置项")
		}
		if string(v) == "null" {
			// 老版本可将无设备名单保存为 null，写请求必须显式给出数组。
			if disk && key == "forced_macs" {
				continue
			}
			return p, errors.New("护航配置不可为 null")
		}
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, errors.New("护航配置字段类型错误")
	}
	if p.ManualMACs != nil {
		if p.ForcedMACs != nil {
			return p, errors.New("不能同时指定两份护航名单")
		}
		p.ForcedMACs = p.ManualMACs
	}
	if p.Expected != nil && p.ForcedMACs == nil {
		return p, errors.New("原名单需要配合新名单使用")
	}
	var err error
	if p.ForcedMACs, err = expressMACs(p.ForcedMACs); err != nil {
		return p, err
	}
	if p.Expected, err = expressMACs(p.Expected); err != nil {
		return p, err
	}
	if v := p.BgCeilPct; v != nil && (*v < 50 || *v > 98) {
		return p, errors.New("bg_ceil_pct must be 50..98")
	}
	if v := p.HoldAfterEndSec; v != nil && (*v < 5 || *v > 600) {
		return p, errors.New("hold_after_end_sec must be 5..600")
	}
	if v := p.MaxConcurrentDstIPs; v != nil && (*v < 8 || *v > 2000) {
		return p, errors.New("max_concurrent_dst_ips must be 8..2000")
	}
	return p, nil
}

func (p expressPatch) apply(c VectorExpressConfig) VectorExpressConfig {
	if p.Enabled != nil {
		c.Enabled = *p.Enabled
	}
	if p.AutoDetect != nil {
		c.AutoDetect = *p.AutoDetect
	}
	if p.ForcedMACs != nil {
		c.ForcedMACs = p.ForcedMACs
	}
	if p.BgCeilPct != nil {
		c.BgCeilPct = *p.BgCeilPct
	}
	if p.HoldAfterEndSec != nil {
		c.HoldAfterEndSec = *p.HoldAfterEndSec
	}
	if p.MaxConcurrentDstIPs != nil {
		c.MaxConcurrentDstIPs = *p.MaxConcurrentDstIPs
	}
	return c
}

func (e *vectorExpressEngine) readExpressConfig() (VectorExpressConfig, error) {
	def := defaultVectorExpressConfig()
	b, _, err := readBackupRegular(e.configPath(), expressConfigLimit)
	if os.IsNotExist(err) {
		return def, nil
	}
	if err != nil {
		return def, errors.New("无法读取护航配置")
	}
	p, err := parseExpressPatch(b, true)
	if err != nil {
		return def, err
	}
	return p.apply(def), nil
}

// 以操作锁串行化备份恢复与页面保存，在读回校验前不替换活动配置。
// 不持有状态机锁等待磁盘或调用调度器。
func (s *server) saveExpressConfig(e *vectorExpressEngine, patch expressPatch) (int, error) {
	if !s.actionMu.TryLock() {
		return 409, errors.New("其他配置操作正在进行，请刷新后重试")
	}
	defer s.actionMu.Unlock()
	e.cfgSaveMu.Lock()
	defer e.cfgSaveMu.Unlock()
	release, err := acquireConfigWriteLock(s.hncDir)
	if err != nil {
		return 503, err
	}
	defer release()
	current, err := e.readExpressConfig()
	if err != nil {
		return 503, err
	}
	if patch.Expected != nil && !expressStringSliceEqual(current.ForcedMACs, patch.Expected) {
		return 409, errors.New("护航名单已更新，请刷新后重试")
	}
	next := patch.apply(current)
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil || len(b) > expressConfigLimit {
		return 400, errors.New("无法保存这份护航配置")
	}
	if err = writeFileAtomicWithPerm(e.configPath(), b, 0600); err != nil {
		return 500, errors.New("护航配置写入失败")
	}
	if saved, _, err := readBackupRegular(e.configPath(), expressConfigLimit); err != nil || !bytes.Equal(saved, b) {
		return 500, errors.New("护航配置读回不一致，请刷新确认")
	}
	e.mu.Lock()
	e.cfg = next
	e.configError = ""
	e.mu.Unlock()
	return 200, nil
}

func (s *server) apiVectorExpress(w http.ResponseWriter, r *http.Request) {
	e := s.v6State().express
	off := func() bool {
		act := activityNow()
		return e.isHotspotOffReadOnly() || act.Known && !act.HotspotActive && !s.simActive()
	}
	if r.Method == http.MethodGet {
		now := time.Now()
		if off() {
			writeJSON(w, 200, e.ReadOnlySnapshot(now))
			return
		}
		e.mu.Lock()
		snap := e.buildSnapshotLocked(now)
		e.mu.Unlock()
		writeJSON(w, 200, snap)
		return
	}
	s.requireMutation(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		p, parseErr := parseExpressPatch(b, false)
		if err != nil || parseErr != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad params", "detail": errors.Join(err, parseErr).Error()})
			return
		}
		if s.rejectExpiredAction(w, r) {
			return
		}
		if code, err := s.saveExpressConfig(e, p); err != nil {
			kind := "write failed"
			if code == 409 {
				kind = "conflict"
			}
			writeJSON(w, code, map[string]any{"ok": false, "error": kind, "detail": err.Error()})
			return
		}
		now := time.Now()
		if off() {
			writeJSON(w, 200, e.ReadOnlySnapshot(now))
			return
		}
		snap := e.Step(now, e.sampleSignals(now))
		e.Wake()
		writeJSON(w, 200, snap)
	})(w, r)
}
