package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"strings"
	"time"
)

// 两个输入必须各自完整。解码失败时保留上次的内核与 DNS 规则，
// 不让 json.Unmarshal 写入的半截切片参与下一次读改写。
type connSources struct {
	blocks             connBlockFile
	apps               appControlsFile
	blockData, appData []byte
	retryDelete        string
}

func decodeConnBlocks(b []byte) (connBlockFile, error) {
	var f connBlockFile
	if b == nil {
		return f, nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil || obj["items"] == nil || json.Unmarshal(obj["items"], &f.Items) != nil || len(f.Items) > connBlockMaxItems {
		return connBlockFile{}, errors.New("连接封锁配置损坏")
	}
	for i := range f.Items {
		it := &f.Items[i]
		it.MAC = strings.ToLower(it.MAC)
		if !validMAC(it.MAC) {
			return connBlockFile{}, errors.New("封锁设备地址无效")
		}
		switch it.Kind {
		case "domain":
			it.Value = strings.TrimSuffix(strings.ToLower(it.Value), ".")
			if !domainRe.MatchString(it.Value) || len(it.Value) > 253 {
				return connBlockFile{}, errors.New("封锁域名无效")
			}
		case "ip":
			ip := net.ParseIP(it.Value)
			if ip == nil {
				return connBlockFile{}, errors.New("封锁 IP 无效")
			}
			it.Value = ip.String()
		default:
			return connBlockFile{}, errors.New("封锁项类型无效")
		}
	}
	return f, nil
}
func decodeAppControls(b []byte) (appControlsFile, error) {
	var f appControlsFile
	if b == nil {
		return f, nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil || (obj["category_blocks"] == nil && obj["time_limits"] == nil) ||
		json.Unmarshal(b, &f) != nil || len(f.TimeLimits) > appCtlMaxLimits || len(f.CategoryBlocks) > appCtlMaxCatBlocks {
		return appControlsFile{}, errors.New("应用控制配置损坏")
	}
	for i := range f.TimeLimits {
		l := &f.TimeLimits[i]
		l.MAC = strings.ToLower(l.MAC)
		if !validMAC(l.MAC) || !validCtlID(l.AppID) || l.Minutes < 1 || l.Minutes > appTimeMaxMinutes {
			return appControlsFile{}, errors.New("应用时长规则无效")
		}
	}
	for i := range f.CategoryBlocks {
		c := &f.CategoryBlocks[i]
		c.MAC = strings.ToLower(c.MAC)
		if !validMAC(c.MAC) || !validCtlID(c.Category) {
			return appControlsFile{}, errors.New("应用类别规则无效")
		}
	}
	return f, nil
}

func (s *server) readConnSources(prev filterSync) (connSources, error) {
	dir := s.hncDir
	seen := s.filterSeen.Load()
	prev.HadConfig = prev.HadConfig || seen&seenConnBlocks != 0
	prev.HadApps = prev.HadApps || seen&seenAppControls != 0
	var x connSources
	var err error
	x.blockData, err = filterConfigBytes(dir, connBlocksPath(dir), prev.HadConfig)
	if err != nil {
		return x, err
	}
	if x.blockData != nil {
		s.filterSeen.Or(seenConnBlocks)
	}
	x.blocks, err = decodeConnBlocks(x.blockData)
	if err != nil {
		return x, err
	}
	x.appData, err = filterConfigBytes(dir, appControlsPath(dir), prev.HadApps)
	if err != nil {
		return x, err
	}
	if x.appData != nil {
		s.filterSeen.Or(seenAppControls)
	}
	x.apps, err = decodeAppControls(x.appData)
	return x, err
}
func (x connSources) unchanged(dir string) bool {
	b, err := filterConfigBytes(dir, connBlocksPath(dir), x.blockData != nil)
	if err != nil || !bytes.Equal(b, x.blockData) {
		return false
	}
	a, err := filterConfigBytes(dir, appControlsPath(dir), x.appData != nil)
	return err == nil && bytes.Equal(a, x.appData)
}

func (x connSources) digest() string {
	// 模拟设备只产生展示配置，不得让模拟操作改写真机的核验结论。
	var real appControlsFile
	for _, it := range x.apps.TimeLimits {
		if !dpiCtlSkipMAC(it.MAC) {
			real.TimeLimits = append(real.TimeLimits, it)
		}
	}
	for _, it := range x.apps.CategoryBlocks {
		if !dpiCtlSkipMAC(it.MAC) {
			real.CategoryBlocks = append(real.CategoryBlocks, it)
		}
	}
	data, _ := json.Marshal(real)
	return filterDigest(x.blockData, data)
}

func appEvidenceKey(mac, source, ref string) string {
	return filterDigest([]byte(mac), []byte(source), []byte(ref))[:32]
}

func derivedEvidence(f connBlockFile) map[string]bool {
	// 只记录本次真正展开出规则的应用/类别。每个来源只保留一个摘要。
	keys := map[string]bool{}
	type target struct{ mac, source, ref string }
	var last target
	for _, it := range f.Items {
		if it.Source != connBlockSrcCategory && it.Source != connBlockSrcAppTime {
			continue
		}
		key := target{it.MAC, it.Source, it.Ref}
		if key != last {
			keys[appEvidenceKey(key.mac, key.source, key.ref)] = true
			last = key
		}
	}
	return keys
}
func (v filterSync) matchesSource(dir string, x connSources) bool {
	return v.State == actionStepVerified && v.Source == x.digest() && v.Iface == readHotspotIfaceName(dir)
}

func (s *server) effectiveBlocks(x connSources, now time.Time) (connBlockFile, error) {
	blocks, _, err := s.connTargetsAt(x, now)
	return blocks, err
}

// 跨日校时未确认时，限时目标与回执必须同用日表的可信日期。
func (s *server) connTargetsAt(x connSources, now time.Time) (connBlockFile, time.Time, error) {
	var derived []connBlock
	if len(x.apps.TimeLimits) > 0 || len(x.apps.CategoryBlocks) > 0 {
		now, _ = clockReportAt(s.hncDir, now)
		var err error
		derived, err = s.connBlockDerivedFrom(x, now)
		if err != nil {
			return connBlockFile{}, time.Time{}, err
		}
	}
	return x.withDerived(derived), now, nil
}

func (x connSources) withDerived(derived []connBlock) connBlockFile {
	f := connBlockFile{Items: make([]connBlock, 0, len(x.blocks.Items)+len(derived))}
	for _, group := range [][]connBlock{x.blocks.Items, derived} {
		for _, it := range group {
			if !dpiCtlSkipMAC(it.MAC) {
				f.Items = append(f.Items, it)
			}
		}
	}
	return f
}

func (s *server) matchesConnTargets(prev filterSync, all connBlockFile) bool {
	// 不同来源的地址可能重叠，合并后的地址摘要不能单独证明每条策略生效。
	if !maps.Equal(prev.ActiveApps, derivedEvidence(all)) {
		return false
	}
	lines, wait := s.expandConnBlockTargets(all)
	if wait {
		return false
	}
	ips := []byte(joinLines(lines))
	dns := []byte(joinLines(expandConnBlockDomains(all)))
	return prev.Target == filterDigest(ips, dns, []byte(prev.Iface))
}

func (s *server) blocksForAPI(mac string, now time.Time) ([]connBlock, bool, bool) {
	prev := lastFilterSync(s.hncDir, connSyncFile)
	x, err := s.readConnSources(prev)
	if err != nil {
		return nil, false, true
	}
	var out []connBlock
	all, err := s.effectiveBlocks(x, now)
	if err != nil {
		return nil, false, true
	}
	for _, it := range all.Items {
		if it.MAC == mac {
			out = append(out, it)
		}
	}
	pending := !prev.matchesSource(s.hncDir, x) && (prev.State != "" || len(out) > 0)
	if !pending && prev.State == actionStepVerified {
		// 反查表会在两次后台同步之间先变化。新展开的地址仍是期望目标，无法证明已封锁。
		pending = !s.matchesConnTargets(prev, all)
	}
	return out, true, pending
}
