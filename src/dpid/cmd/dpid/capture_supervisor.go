package main

import (
	"context"
	"errors"
	"log"
	"path/filepath"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
)

func (g *hotspotLease) resetHotspotSession(sw *output.Writer, tracker *shmRuntimeTracker) {
	if g != nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.stopped {
			return
		}
		g.begin()
	}
	now := time.Now()
	// 与独立 SHM/conntrack 更新同步，禁止上一轮扫描在清空后反向覆盖。
	conntrackScanMu.Lock()
	if tracker != nil {
		tracker.resetIdle(true)
		tracker.conntrackUpdatedUnix.Store(0)
	}
	err := sw.ResetHotspotEvidence(now)
	conntrackScanMu.Unlock()
	if flowLog != nil {
		err = errors.Join(err, flowLog.ResetSession(now))
		session := sw.BindFlowSession(flowLog)
		if g != nil {
			g.session = session
			if err == nil {
				err = sw.CommitHotspotEvidence(flowLog, g.commit)
			}
			g.notify()
		}
	}
	if err != nil {
		log.Printf("WARN: reset previous hotspot evidence: %v", err)
	}
	if tracker != nil {
		tracker.notifyPoke()
	}
}

// 启动时缺少 AF_PACKET 或中途打开失败并不等于整个进程生命周期均不可用。
// 非接口类错误固定冷却，避免权限长期拒绝时被高频 activity 通知绕过。
// 显式关闭、配置损坏、崩溃保护均由上层独立处理，禁止进入这个重试循环。
func superviseCapture(ctx context.Context, cfg Config, pr probe.Result, sw *output.Writer,
	cooldown time.Duration, check func() error, run func(probe.Result) error) {
	if cfg.DisableCapture || cfg.invalidConfig {
		return
	}
	for ctx.Err() == nil {
		if canCapture(cfg, pr) {
			if pr.APIface != "" {
				armCrashFlag(cfg.RunDir)
			}
			err := run(pr)
			if err == nil || ctx.Err() != nil {
				return
			}
			reason := "open/run capture failed: " + err.Error()
			log.Printf("WARN: %s, retry in %s", reason, cooldown)
			sw.SetMode(string(ModeBlind), reason, pr.APIface, pr.TLSReassembly, pr.OffloadHint, pr.IPv6Capture)
		}
		clearCrashFlag(cfg.RunDir)
		for ctx.Err() == nil {
			if err := sw.Flush(); err != nil {
				log.Printf("WARN: flush capture outage: %v", err)
			}
			if cont, _ := sleepOrWake(ctx, cooldown, nil); !cont {
				return
			}
			if !isHotspotActiveOrUnknown(cfg.RunDir) {
				continue
			}
			err := check()
			reason := ""
			if err != nil {
				reason = err.Error()
			}
			if pr.AFPacketAvailable != (err == nil) || pr.AFPacketError != reason {
				pr.Timestamp = time.Now().Unix()
				pr.AFPacketAvailable, pr.AFPacketError = err == nil, reason
				if err != nil {
					sw.SetMode(string(ModeBlind), "AF_PACKET unavailable: "+reason, "", pr.TLSReassembly, pr.OffloadHint, pr.IPv6Capture)
				} else {
					pr.APIface = resolveCurrentIface(cfg)
					pr.APIfaceSource = "recovery"
				}
				if writeErr := probe.WriteJSON(filepath.Join(cfg.RunDir, probeFileName), pr); writeErr != nil {
					log.Printf("WARN: write recovered probe: %v", writeErr)
				}
			}
			if err == nil {
				break
			}
		}
	}
}

type captureProgress struct {
	packets, rx uint64
	since       time.Time
}

// 从最后一次包计数变化开始观察。仅在有持续接口流量时触发一次重绑，
// 不把空闲、计数器重置或首次采样误判为故障。
func (p *captureProgress) stalled(now time.Time, packets, rx uint64, observed bool) bool {
	growing := rx > p.rx
	if !observed || packets != p.packets || !growing || now.Before(p.since) {
		p.since = time.Time{}
	} else if p.since.IsZero() {
		p.since = now
	}
	p.packets, p.rx = packets, rx
	if growing && !p.since.IsZero() && now.Sub(p.since) >= 3*time.Minute {
		p.since = time.Time{}
		return true
	}
	return false
}
