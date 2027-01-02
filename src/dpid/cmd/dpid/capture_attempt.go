package main

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/leakguard"
	"hnc.io/dpid/output"
	"hnc.io/dpid/probe"
	"hnc.io/dpid/rebind"
)

// 一次绑定独占句柄、握手计数和日志额度。重开同一接口也不能沿用旧值。
type captureAttempt struct {
	quicHandshakes atomic.Uint64
	debugBudget    *atomic.Int64
	cfg            Config
	handle         captureRunner
	sw             *output.Writer
	devID          *output.DeviceIdentifier
	ipNames        *output.IPNameTable
	leaks          *leakguard.Engine
	tracker        *shmRuntimeTracker
}

func (a *captureAttempt) run(parent context.Context, pr probe.Result, iface string, attempt int, rebindCount *atomic.Int64, wakePeers func()) (bool, error) {
	if a.tracker != nil {
		a.tracker.bindCapture(a.cfg.hotspotOff)
	}
	refreshHotspotContext(iface)
	seedSHMTrackerFromARP(a.tracker, iface, time.Now().Unix())

	ctx, cancel := context.WithCancel(parent)
	epoch := a.sw.SetMode(string(ModeOK), "", iface, pr.TLSReassembly, pr.OffloadHint, pr.IPv6Capture)
	if err := a.sw.Flush(); err != nil {
		a.cfg.manual.finish("state_failed", nil)
	} else {
		a.cfg.manual.finish(rebind.Bound, a.handle)
	}

	var workers sync.WaitGroup
	workers.Go(func() { rebindCheckLoop(ctx, a.handle, a.cfg, pr, a.sw, rebindCount, cancel) })
	log.Printf("capture started on %s (snaplen=%d, rcvbuf=%d, attempt=%d)", iface, a.cfg.Snaplen, a.cfg.RcvBufBytes, attempt)
	if wakePeers != nil {
		wakePeers()
	}

	workers.Go(func() {
		if cont, _ := sleepOrWake(ctx, 5*time.Minute, nil); cont {
			clearCrashFlag(a.cfg.RunDir)
			log.Printf("capture healthy for 5m; crash protection reviewed")
		}
	})
	if a.cfg.LogLevel == "debug" {
		a.debugBudget = new(atomic.Int64)
		reset := func() { a.debugBudget.Store(debugEventsPerSec) }
		reset()
		workers.Go(func() { runFixedTicker(ctx, time.Second, reset) })
	}
	workers.Go(func() { a.sample(ctx, epoch) })
	workers.Go(func() { a.logStats(ctx) })
	workers.Go(func() {
		for {
			scanConntrackOrthogonal(a.cfg, a.sw, a.ipNames, a.tracker)
			if cont, _ := sleepOrWake(ctx, activity.ConntrackEvery(actReader.Get()), nil); !cont {
				return
			}
		}
	})

	err := a.handle.Run(ctx, a.onEvent)
	// 必须在主动取消前区分驱逐与异常退出，等旧读者全部返回后才能换代。
	evicted := ctx.Err() != nil
	cancel()
	workers.Wait()
	a.handle.Close()
	a.cfg.lease.resetHotspotSession(a.sw, a.tracker)
	return evicted, err
}

func (a *captureAttempt) sample(ctx context.Context, epoch uint64) {
	for waitCaptureSample(ctx, a.cfg.sampleWake, actReader.Get) {
		// 回调前采集器已记录 TLS 总数。先取子集，避免跨样本时子集超过总数。
		quic := a.quicHandshakes.Load()
		s := a.handle.Stats()
		active := actReader.Get()
		a.sw.ObserveCaptureStats(epoch, output.Stats{
			Packets:        s.Packets,
			KernelDrops:    s.KernelDrops,
			DNSEvents:      s.DNSEvents,
			TLSEvents:      s.TLSEvents,
			QUICHandshakes: quic,
			FlowEvents:     s.FlowEvents,
			IgnoredPackets: s.IgnoredPackets,
			ParseErrors:    s.ParseErrors,
			IPAppMapSize:   a.sw.IPAppMapSize(),
			HTTPEvents:     s.HTTPEvents,
		}, active.OK && active.Hotspot && active.Clients > 0, time.Now())
		if err := a.sw.Flush(); err != nil {
			log.Printf("WARN: flush state: %v", err)
		}
	}
}

func (a *captureAttempt) logStats(ctx context.Context) {
	var lastPkts, lastEv uint64
	var lastLog time.Time
	runFixedTicker(ctx, 15*time.Second, func() {
		s := a.handle.Stats()
		ev := s.DNSEvents + s.TLSEvents + s.FlowEvents + s.DevHintEvents + s.HTTPEvents
		if s.Packets == lastPkts && ev == lastEv && time.Since(lastLog) < 5*time.Minute {
			return
		}
		lastPkts, lastEv, lastLog = s.Packets, ev, time.Now()
		log.Printf("stats: pkts=%d drops=%d dns=%d tls=%d flow=%d devhint=%d ignored=%d perr=%d quic_init=%d quic_ok=%d quic_fail=%d quic_sni=%d gquic_sni=%d gquic_skip=%d http=%d leaks=%d lg_drop=%d tls_partial=%d tls_pending=%d tls_reasm=%d tls_giveup=%d ipnames=%d",
			s.Packets, s.KernelDrops, s.DNSEvents, s.TLSEvents, s.FlowEvents, s.DevHintEvents, s.IgnoredPackets, s.ParseErrors,
			s.QUICInitial, s.QUICDecryptOK, s.QUICDecryptFail, s.QUICSNI, s.GQUICSNI, s.GQUICSkipped,
			s.HTTPEvents, a.leaks.TotalLeaks(), a.leaks.DroppedCount(),
			s.TLSPartial, s.TLSPending, s.TLSReassembled, s.TLSGaveUp, a.ipNames.Len())
	})
}

func (a *captureAttempt) onEvent(ev capture.Event) {
	clientMAC := ev.ClientMAC.String()
	clientIP := ev.ClientIP.String()
	remoteIP := ev.RemoteIP.String()
	nowUnix := ev.Time.Unix()

	if clientMAC != "" && ev.Kind != capture.EventDevHint {
		a.leaks.RegisterKnownMAC(clientMAC)
	}

	switch ev.Kind {
	case capture.EventDNS:
		a.sw.RecordDNS(clientMAC, clientIP, remoteIP, ev.DNS.QName, ev.Time)
		a.tracker.observePacket(clientMAC, clientIP, remoteIP, ev.IsUDP, 53, ev.Bytes, !ev.DNS.IsResponse, nowUnix)
		if ev.DNS.IsResponse && len(ev.DNS.Records) > 0 {
			a.ipNames.RecordDNSAnswers(ev.DNS.QName, ev.DNS.Records, ev.Time, output.CaptureClientKey(clientMAC, clientIP))
			output.RecordDNSChainForInfra(ev.DNS.QName, ev.DNS.Records, nil, nowUnix)
			a.sw.RecordDNSAnswersMeta(clientMAC, ev.DNS.QName, ev.DNS.Records, ev.Time)
		}
	case capture.EventTLSClientHello:
		if ev.TLS.IsQUIC {
			a.quicHandshakes.Add(1)
		}
		// DNS 关联仅作旁证，不得把推测的名称冒充为 TLS 明文 SNI。
		a.sw.ObserveHandshakeSideChannel(clientMAC, clientIP, remoteIP, ev.TLS.SNI, ev.TLS.IsQUIC, ev.DSCP, ev.DstPort, ev.Time)
		var firstALPN string
		if len(ev.TLS.ALPN) > 0 && len(ev.TLS.ALPN[0]) <= 32 {
			firstALPN = ev.TLS.ALPN[0]
		}
		a.sw.RecordTLS(clientMAC, clientIP, remoteIP, ev.TLS.SNI, ev.TLS.JA4, ev.Time, ev.TLS.QTP, firstALPN)
		a.tracker.observePacket(clientMAC, clientIP, remoteIP, ev.IsUDP, ev.DstPort, ev.Bytes, true, nowUnix)
		recordFlowFP(ev, clientMAC, clientIP, remoteIP) // v6.x DPI v2
		if ev.TLS.SNI != "" && !output.IsECHOuterHost(ev.TLS.SNI) {
			a.ipNames.RecordConnName(remoteIP, ev.TLS.SNI, output.IPNameSrcSNI, ev.Time, output.CaptureClientKey(clientMAC, clientIP))
		}
	case capture.EventHTTP:
		// v5.18: 域名 Host 头同步归因与反查表; v6.0.0: 全量前 4096B 明文请求非阻塞投递 LeakGuard。
		if ev.TLS.SNI != "" {
			a.sw.RecordTLS(clientMAC, clientIP, remoteIP, ev.TLS.SNI, "", ev.Time)
			a.ipNames.RecordConnName(remoteIP, ev.TLS.SNI, output.IPNameSrcHTTP, ev.Time, output.CaptureClientKey(clientMAC, clientIP))
		}
		a.tracker.observePacket(clientMAC, clientIP, remoteIP, false, ev.DstPort, ev.Bytes, true, nowUnix)
		if ev.HTTP != nil {
			dstHost := ev.HTTP.Host
			if dstHost == "" {
				if e, ok := a.ipNames.LookupForClient(remoteIP, output.CaptureClientKey(clientMAC, clientIP), ev.Time); ok && e.Name != "" {
					dstHost = e.Name
				}
			}
			if dstHost == "" {
				dstHost = ev.HTTP.RawHost
			}
			if dstHost == "" {
				dstHost = remoteIP
			}
			a.leaks.Submit(leakguard.PacketInput{
				Time:       ev.Time,
				ClientMAC:  clientMAC,
				ClientIP:   clientIP,
				DstIP:      remoteIP,
				SrcPort:    ev.SrcPort,
				DstPort:    ev.DstPort,
				Method:     ev.HTTP.Method,
				Path:       ev.HTTP.Path,
				DstHost:    dstHost,
				UserAgent:  ev.HTTP.UserAgent,
				RawPayload: ev.HTTP.RawPayload,
			})
		}
	case capture.EventDevHint:
		if ev.Dev != nil {
			a.leaks.RegisterKnownMAC(ev.Dev.MAC)
			a.devID.ObserveHint(toDeviceHint(ev.Dev), ev.Time)
		}
	case capture.EventFlow:
		port := ev.DstPort
		txFromClient := ev.SrcIP.Equal(ev.ClientIP)
		if !txFromClient {
			port = ev.SrcPort
		}
		a.sw.RecordFlow(clientMAC, clientIP, remoteIP, ev.IsUDP, port, uint64(ev.Bytes), txFromClient, ev.Time)
		a.sw.ObserveFlowSideChannel(clientMAC, clientIP, remoteIP, ev.IsUDP, ev.IsIPv6, ev.SrcPort, ev.DstPort, uint64(ev.Bytes), txFromClient, ev.DSCP, ev.TCPFlags, ev.UDPSig, ev.Time)
		a.tracker.observePacket(clientMAC, clientIP, remoteIP, ev.IsUDP, port, ev.Bytes, txFromClient, nowUnix)
	}

	if a.debugBudget == nil || a.debugBudget.Add(-1) < 0 {
		return
	}
	switch ev.Kind {
	case capture.EventDNS:
		log.Printf("DNS client=%s/%s remote=%s qname=%q qtype=%d resp=%v ttl=%d answers=%d",
			ev.ClientMAC, ev.ClientIP, ev.RemoteIP, ev.DNS.QName, ev.DNS.QType, ev.DNS.IsResponse, ev.DNS.TTL, len(ev.DNS.Answers))
	case capture.EventTLSClientHello:
		log.Printf("TLS-CH client=%s/%s remote=%s sni=%q alpn=%v ja4=%s quic=%v ech=%v partial=%v reasm=%v",
			ev.ClientMAC, ev.ClientIP, ev.RemoteIP, ev.TLS.SNI, ev.TLS.ALPN, ev.TLS.JA4, ev.TLS.IsQUIC, ev.TLS.ECH, ev.TLS.Partial, ev.TLS.Reassembled)
	case capture.EventHTTP:
		log.Printf("HTTP client=%s/%s remote=%s:%d host=%q ua=%q",
			ev.ClientMAC, ev.ClientIP, ev.RemoteIP, ev.DstPort, ev.TLS.SNI, ev.TLS.UserAgent)
	case capture.EventDevHint:
		if ev.Dev != nil {
			log.Printf("DEVHINT mac=%s src=%s host=%q vc=%q fp=%q model=%q ua=%q svc=%v",
				ev.Dev.MAC, ev.Dev.Source, ev.Dev.Hostname, ev.Dev.VendorClass, ev.Dev.ParamList, ev.Dev.Model, ev.Dev.UserAgent, ev.Dev.Services)
		}
	case capture.EventFlow:
		log.Printf("FLOW client=%s/%s remote=%s udp=%v sport=%d dport=%d bytes=%d v6=%v",
			ev.ClientMAC, ev.ClientIP, ev.RemoteIP, ev.IsUDP, ev.SrcPort, ev.DstPort, ev.Bytes, ev.IsIPv6)
	}
}
