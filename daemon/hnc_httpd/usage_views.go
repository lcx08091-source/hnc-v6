package main

import (
	"sync/atomic"
	"time"
)

// 连接表不完整时计量必须保留差分基线，但它的实时推断不能跨热点展示或调度。
// 一次请求只在批次边界核验，避免在每条连接上重复读锁文件。
type usageObservation struct {
	dir, session string
	at           time.Time
}

var publishedUsage atomic.Pointer[usageObservation]

func (s *server) usageObservation(now time.Time) *usageObservation {
	p := publishedUsage.Load()
	if p == nil || p.dir != s.hncDir || p.session == "" {
		return nil
	}
	lim := fgValidity(powerCurrent("app_usage"))
	// Android 深睡期间单调钟可能暂停，同时检查墙钟差。
	age, wall := now.Sub(p.at), now.Round(0).Sub(p.at.Round(0))
	if age < -5*time.Second || age > lim || wall < -5*time.Second || wall > lim || dpiSession(p.dir) != p.session {
		return nil
	}
	return p
}

func (p *usageObservation) current() bool {
	return p != nil && publishedUsage.Load() == p && dpiSession(p.dir) == p.session
}

func (s *server) currentUsageViews(now time.Time) (map[string]trafficType, map[string]fgView, map[string]vpnVerdict) {
	p := s.usageObservation(now)
	if p == nil {
		return nil, nil, nil
	}
	types, fg, vpn := trafficTypesByMAC(), fgViewsByMAC(now), identVPNVerdicts()
	if !p.current() {
		return nil, nil, nil
	}
	return types, fg, vpn
}

// publish 每次创建新的 map，发布后只读。地址被另一设备继承时不能沿用原 MAC 的分类。
type usageFlows map[string]fsFlowPub

func (s *server) currentUsageFlows(now time.Time) usageFlows {
	p := s.usageObservation(now)
	if p == nil {
		return nil
	}
	fsPub.mu.Lock()
	flows := fsPub.flows
	fsPub.mu.Unlock()
	if !p.current() {
		return nil
	}
	return flows
}

func (flows usageFlows) lookup(k, mac string) (string, float64, bool) {
	v, ok := flows[k]
	if !ok || mac == "" || v.mac != mac {
		return "", 0, false
	}
	return v.typ, v.conf, true
}
