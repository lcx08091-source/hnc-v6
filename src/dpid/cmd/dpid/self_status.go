package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"hnc.io/dpid/appmeta"
	"hnc.io/dpid/bytestats"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
)

// enabled 控制本机采样，explicit 还包含仅开启归因工作台的情况。
// 两个值分别供字节采样器与应用名称刷新任务读取。
type selfAttribution struct {
	enabled, explicit       atomic.Bool
	agg                     *output.SelfAttribAggregator
	captureFlag, attribFlag string
	byteSwitch, status      wakeSignal
}

func (a *selfAttribution) flags() (enabled, explicit bool) {
	enabled = output.ControlFlagEnabled(a.captureFlag)
	return enabled, enabled || output.ControlFlagEnabled(a.attribFlag)
}

func (s *daemon) startSelf(ctx context.Context, initialAP string) *appmeta.Resolver {
	cfg := s.cfg
	studio := output.SelfStudioDir(s.root)
	if err := os.MkdirAll(studio, 0o755); err != nil {
		log.Printf("WARN: mkdir self_studio %s: %v", studio, err)
	}
	a := &selfAttribution{
		agg:         output.NewSelfAttribAggregator(studio),
		captureFlag: filepath.Join(cfg.RunDir, "self_capture.enabled"),
		attribFlag:  filepath.Join(cfg.RunDir, "self_attrib.enabled"),
		byteSwitch:  newWakeSignal(),
		status:      newWakeSignal(),
	}
	_, explicit := a.flags()
	a.explicit.Store(explicit)

	overrides := "/data/local/hnc/etc/app_labels.json"
	resolver := appmeta.NewResolver(overrides)
	dexPath := resolveAppLabelDex()
	resolver.EnableLiveLabels(dexPath, filepath.Join(s.root, "data", "app_labels_live.json"))
	resolver.SetIdleHook(func() bool {
		return actReader.Get().HotspotOff() && !a.explicit.Load()
	}, s.labels)
	resolver.StartLiveRefresh(ctx)
	a.agg.SetAppMetaResolver(resolver)
	curated, overridden := resolver.LabelCount()
	log.Printf("appmeta: resolver ready (curated=%d, override=%d, dex=%s, from %s)",
		curated, overridden, dexPath, overrides)

	s.workers.Go(func() { s.runSelfStatus(ctx, a) })
	s.workers.Go(func() {
		runSelfCaptures(ctx, cfg, a.agg, s.ipNames, s.leaks, s.events, func() ([]capture.SelfIfaceCandidate, error) {
			ap := resolveCurrentIface(cfg)
			if ap == "" && (initialAP != "wlan0" || isWlan0AllowedAsAP(cfg.RunDir)) {
				ap = initialAP
			}
			return capture.DiscoverSelfCandidates(ap)
		}, a.status.notify)
	})
	go a.agg.RunAutoExpander(ctx, cfg.RunDir)
	s.workers.Go(func() {
		runByteSampler(ctx, a.agg, a.enabled.Load, a.byteSwitch, bytestats.DetectContext)
	})
	return resolver
}

func (s *daemon) runSelfStatus(ctx context.Context, a *selfAttribution) {
	// 归因快照与采样器一起启停。停采后的开关复查由目录监听和退避补查负责。
	var sampler samplerTask
	defer sampler.stop()
	var sampled <-chan struct{}
	var lastPublish time.Time
	canSample := func() bool {
		if !a.enabled.Load() {
			return false
		}
		if output.ControlFlagEnabled(a.captureFlag) {
			return true
		}
		// 丢失停采通知时也先跳过本轮，再唤醒开关复核。
		s.self.notify()
		return false
	}

	wasOff := actReader.Get().HotspotOff()
	step := func(doSnapshot bool) {
		captureOn, explicit := a.flags()
		changed := a.enabled.Swap(captureOn) != captureOn
		wasExplicit := a.explicit.Swap(explicit)
		if captureOn {
			a.agg.SetEnabled(true, "")
		} else {
			a.agg.SetEnabled(false, "self-capture flag file not present")
		}
		if changed {
			a.byteSwitch.notify()
		}
		off := actReader.Get().HotspotOff()
		if wasOff && !off {
			s.wakeAll()
		}
		if !wasExplicit && explicit {
			s.labels.notify()
		}
		wasOff = off
		switch {
		case changed && captureOn:
			// 每次启用都换通知通道，旧采样的完成信号不能跨代。
			ready := newWakeSignal()
			sampled = ready
			sampler.start(ctx, func(ctx context.Context) {
				a.agg.RunSamplerNotify(ctx, canSample, ready)
			})
		case changed:
			sampled = nil
			lastPublish = time.Time{}
			sampler.stop()
		}
		if doSnapshot || changed {
			state := a.agg.Snapshot()
			if ctx.Err() == nil {
				s.sw.SetSelf(state)
			}
		}
	}

	step(true)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-s.self:
			step(false)
		case <-a.status:
			step(true)
			if ctx.Err() != nil {
				return
			}
			if err := s.sw.Flush(); err != nil {
				log.Printf("WARN: publish self capture change: %v", err)
			}
		case <-sampled:
			// 等 UID 表提交完成再取快照，避免两个独立的同周期定时器总读到上一轮。
			step(true)
			now := time.Now()
			if ctx.Err() != nil || !a.enabled.Load() || !selfPublishDue(actReader.Get(), lastPublish, now) {
				continue
			}
			lastPublish = now
			if err := s.sw.FlushSelfIfIdle(now); err != nil {
				log.Printf("WARN: publish self sample: %v", err)
			}
		}
	}
}
