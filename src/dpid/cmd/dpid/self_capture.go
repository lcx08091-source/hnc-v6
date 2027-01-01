// v5.6.0-rc1 — self-iface AF_PACKET capture supervisor.
//
// This file is the third pillar of HNC's traffic awareness, alongside
// the AP capture (runCapture, watches the hotspot iface) and the /proc/net
// sampler (selfAttrib.RunSampler, uid → app attribution).
//
// Its job: open AF_PACKET capture handles on the device's *own* interfaces
// (rmnet0, wlan0, etc) and route the SNI events it extracts into selfAttrib,
// *not* into the main Writer — these flows belong to the device itself, not
// to a hotspot client.
//
// ── Lifecycle ──────────────────────────────────────────────────────────
// 监听授权变更。只有采集启用时才每 30 秒复查接口。
//
//   - flag file (`/data/local/hnc/run/self_capture.enabled`) absent
//     → cancel all live captures, push empty Interfaces[] to selfAttrib, idle
//
//   - flag file present
//     → DiscoverSelfCandidates(currentAP) lists eligible ifaces
//     → reconcile: spawn new captures, cancel vanished ones
//     → push current per-iface state (Started/Restarts/TLS/DNS counts)
//
// ── Per-iface capture ──────────────────────────────────────────────────
// capture.Open with the default BPF (TCP/443 + UDP/53 + UDP/443 — same as
// the AP capture; IsSelfBPFFilter() currently returns "" by design).
//
// 核实本机套接字的连接信息后，才能确定 TLS ClientHello 的归属。
// On any error (open / run): log, exit; reconciler restarts on next tick.
//
// ── Why this isn't fused into runCapture ──────────────────────────────
// The AP capture has a different failure model — the AP iface is the
// raison d'être of HNC, so its disappearance is degraded mode (SetMode
// "blind") and we back off + retry forever. Self ifaces come and go
// freely (airplane mode, dual-SIM swap, USB tether plug/unplug); their
// disappearance is routine, not a failure. Keeping them in a separate
// supervisor lets each pillar fail in its own appropriate way.

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/capture"
	"hnc.io/dpid/leakguard"
	"hnc.io/dpid/output"
)

const (
	// selfRescanInterval bounds how quickly we notice new ifaces (rmnet0
	// appearing after airplane mode off) or vanished ifaces. 30s is a
	// compromise between snappiness and /sys/class/net scan cost.
	selfRescanInterval = 30 * time.Second
)

// v5.24 T1: 本机带标签样本工厂(标准答案采集)。
//
// 与本机抓包共用同一个开关(run/self_capture.enabled): reconcile 里开关打开时
// 拉起、关掉时收摊。抓包回调只读指针调 Observe, 因此用 atomic 存, 回调侧不加锁。
// 生命周期挂在 runSelfCaptures 的 ctx 下: 开关关掉或 dpid 退出都会让 Run 收尾
// 关闭文件句柄, 所以「抓包关着就不产生任何样本文件」这条验收能成立。
type labelSamplesHolder struct {
	w      *output.LabelSamplesWriter
	cancel context.CancelFunc
	done   chan struct{}
}

var labelSamples atomic.Pointer[labelSamplesHolder]

// startLabelSamples 幂等: 已在跑直接返回。只由本机采集主循环调用。
func startLabelSamples(ctx context.Context, cfg Config) {
	if h := labelSamples.Load(); h != nil {
		select {
		case <-h.done: // 上次的 Run 已自行退出, 丢掉重开
			labelSamples.CompareAndSwap(h, nil)
		default:
			return
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	studioDir := output.SelfStudioDir(filepath.Dir(filepath.Clean(cfg.RunDir)))
	if err := os.MkdirAll(studioDir, 0o755); err != nil {
		log.Printf("self-capture: mkdir %s: %v", studioDir, err)
		cancel()
		return
	}
	if st, err := os.Lstat(studioDir); err != nil || !st.IsDir() {
		log.Printf("self-capture: invalid sample directory %s", studioDir)
		cancel()
		return
	}
	w := output.NewLabelSamplesWriter(studioDir)
	w.SetRetentionDays(output.SelfStudioLabelRetentionDays)
	h := &labelSamplesHolder{w: w, cancel: cancel, done: make(chan struct{})}
	labelSamples.Store(h)
	go func() {
		w.Run(runCtx)
		close(h.done)
		cancel()
	}()
	log.Printf("self-capture: 本机样本工厂已启动(%s/label_samples.<日期>.jsonl)", studioDir)
}

// stopLabelSamples 幂等: 没在跑直接返回。只由本机采集主循环调用。
// 同步等 Run 退出, 保证关掉开关后不再有写入与残留句柄。
func stopLabelSamples() {
	h := labelSamples.Swap(nil)
	if h == nil {
		return
	}
	h.cancel()
	<-h.done
	st := h.w.Stats()
	log.Printf("self-capture: 本机样本工厂已停止(written=%d dedup=%d drop=%d skip_sys=%d skip_empty=%d capped=%v)",
		st.Written, st.Deduped, st.Dropped, st.SkippedSystem, st.SkippedEmpty, st.Capped)
}

// observeLabelSample 把一条 ClientHello 交给样本工厂。
// 抓包回调专用: 未启用(未开本机抓包)时 h 为 nil, 内部直接返回; 任何情况下都不等 IO。
func observeLabelSample(in output.LabelSampleInput) {
	if h := labelSamples.Load(); h != nil {
		h.w.Observe(in)
	}
}

func flushLabelSamplesNow() bool {
	if h := labelSamples.Load(); h != nil && h.w != nil {
		return h.w.FlushNow()
	}
	return true
}

// liveCap is one active per-iface capture goroutine's bookkeeping.
type liveCap struct {
	// Per-iface counters at offset 0 for 32-bit ARM 64-bit atomic alignment.
	rxBytes   atomic.Uint64
	packets   atomic.Uint64
	tlsEvents atomic.Uint64
	dnsEvents atomic.Uint64
	restarts  atomic.Int64
	opened    atomic.Bool
	changed   chan<- struct{}

	iface     string
	cancel    context.CancelFunc
	done      chan struct{} // closed when the capture goroutine exits
	startedAt int64

	// lastErr is the last open/run error, if any. Surfaced into
	// SelfIfaceState.LastError so the WebUI can show it without us
	// having to invent a separate log stream.
	lastErrMu  sync.Mutex
	lastErr    string
	tunSelfIPs []net.IP
}

func (lc *liveCap) hasTUNSelfIP(ip net.IP) bool {
	if lc == nil || len(lc.tunSelfIPs) == 0 {
		return false
	}
	v4 := ip.To4()
	if len(v4) != 4 {
		return false
	}
	for _, selfIP := range lc.tunSelfIPs {
		if selfIP.Equal(v4) {
			return true
		}
	}
	return false
}

// 热点和本机句柄都向同一录制器提交握手。只有用户明确授权且确实有打开的
// 本机句柄才能补足暂缺的热点来源。保留禁用、配置无效及崩溃保护的原判定。
func (cfg *Config) newRecorder(sw *output.Writer) *capture.Recorder {
	handles := new(atomic.Int32)
	cfg.selfHandles = handles
	flag := filepath.Join(cfg.RunDir, "self_capture.enabled")
	return capture.NewRecorder(filepath.Dir(filepath.Clean(cfg.RunDir)), cfg.RunDir, func() (string, string) {
		mode, reason := sw.CaptureMode()
		if mode == string(ModeBlind) && reason != "invalid_config" && reason != "invalid capture configuration" &&
			handles.Load() > 0 && output.ControlFlagEnabled(flag) {
			return string(ModeOK), ""
		}
		return mode, reason
	})
}

func (lc *liveCap) setOpen(open bool) {
	lc.opened.Store(open)
	select {
	case lc.changed <- struct{}{}:
	default:
	}
}

func (lc *liveCap) setErr(s string) {
	lc.lastErrMu.Lock()
	defer lc.lastErrMu.Unlock()
	lc.lastErr = s
}

func (lc *liveCap) getErr() string {
	lc.lastErrMu.Lock()
	defer lc.lastErrMu.Unlock()
	return lc.lastErr
}

// runSelfCaptures is the reconciler loop. Started once from dpid main
// near the selfAttrib goroutine. Returns only when ctx is cancelled.
//
// On return, all live captures are cancelled and waited synchronously
// (via defer cancelAll), so dpid shutdown is deterministic.
func runSelfCaptures(
	ctx context.Context,
	cfg Config,
	selfAttrib *output.SelfAttribAggregator,
	ipNames *output.IPNameTable,
	leakEngine *leakguard.Engine,
	events *selfEvents,
	discover func() ([]capture.SelfIfaceCandidate, error),
	onStatus func(),
) {
	flagPath := filepath.Join(cfg.RunDir, "self_capture.enabled")
	if leakEngine != nil && selfAttrib != nil {
		leakEngine.SetConduitCheck(func(uid int, pkg string) bool {
			return (uid > 0 && selfAttrib.IsFlywheelExcludedUID(uid)) ||
				(pkg != "" && selfAttrib.IsFlywheelExcludedPkg(pkg))
		})
	}

	live := map[string]*liveCap{}
	changed := make(chan struct{}, 1)

	// 只有本循环读写 live，子协程通过 changed 通知句柄变化。
	cancelSelected := func(names []string) {
		// 先全部唤醒再等待，多个回退到 recvfrom 的接口共用一次 500ms 接收超时。
		for _, name := range names {
			live[name].cancel()
		}
		for _, name := range names {
			<-live[name].done
			delete(live, name)
			log.Printf("self-capture[%s]: stopped", name)
		}
	}

	// 复制当前接口状态，供下次发布 dpi_state.json 时使用。
	pushState := func() {
		statuses := make([]output.SelfIfaceState, 0, len(live))
		for name, lc := range live {
			statuses = append(statuses, output.SelfIfaceState{
				Name:        name,
				CaptureOpen: lc.opened.Load(),
				StartedAt:   lc.startedAt,
				Restarts:    lc.restarts.Load(),
				LastError:   lc.getErr(),
				RxBytes:     lc.rxBytes.Load(),
				Packets:     lc.packets.Load(),
				TLSEvents:   lc.tlsEvents.Load(),
				DNSEvents:   lc.dnsEvents.Load(),
			})
		}
		selfAttrib.SetIfaceState(statuses)
	}

	var tk *time.Ticker
	var tick <-chan time.Time
	tracking := false
	cancelAll := func() {
		if !tracking {
			return
		}
		tracking = false
		tk.Stop()
		tick = nil
		selfAttrib.SetLabelSink(nil)
		names := make([]string, 0, len(live))
		for n := range live {
			names = append(names, n)
		}
		cancelSelected(names)
		stopLabelSamples()
		clearProcTCPRows()
		pushState()
	}
	defer cancelAll()

	// 每批事件都从磁盘复核授权。规则、工作台和运行策略的重复通知
	// 不会重新枚举网卡，只有从关到开或周期复查需要扫描。
	reconcile := func(periodic bool) {
		if !output.ControlFlagEnabled(flagPath) {
			cancelAll()
			return
		}
		if !tracking {
			tracking = true
			tk = time.NewTicker(selfRescanInterval)
			tick = tk.C
			selfAttrib.SetLabelSink(observeLabelSample)
		} else if !periodic || actReader.Get().Quiet {
			return
		}
		startLabelSamples(ctx, cfg)
		cands, err := discover()
		if err != nil {
			log.Printf("self-capture: DiscoverSelfCandidates: %v", err)
			return
		}
		if ctx.Err() != nil || selfFlagChanged(flagPath, tracking) {
			cancelAll()
			return
		}
		wantSet := map[string]struct{}{}
		for _, c := range cands {
			wantSet[c.Name] = struct{}{}
		}

		// Stop captures whose iface vanished.
		toStop := []string{}
		for name := range live {
			if _, want := wantSet[name]; !want {
				toStop = append(toStop, name)
			}
		}
		cancelSelected(toStop)

		// v5.12: 回收已自行退出(Open 失败 / Run 出错)的抓包。旧代码只有
		// cancelOne 才从 live 删除, 死掉的条目一直占着位, 下面 "exists →
		// continue" 让该接口永远不会被重新拉起(与函数注释"下个 tick 重启"
		// 的设计相反), 该接口的自抓包直到接口消失前都是死的。
		dead := map[string]*liveCap{}
		for name, lc := range live {
			select {
			case <-lc.done:
				lc.cancel() // 释放 childCtx
				dead[name] = lc
				delete(live, name)
			default:
			}
		}

		// Start captures for newly-discovered ifaces.
		for _, c := range cands {
			if _, exists := live[c.Name]; exists {
				continue
			}
			childCtx, childCancel := context.WithCancel(ctx)
			lc := &liveCap{
				iface:     c.Name,
				changed:   changed,
				cancel:    childCancel,
				done:      make(chan struct{}),
				startedAt: time.Now().Unix(),
			}
			if prev := dead[c.Name]; prev != nil {
				// v5.12: 重启计数 / 最后错误延续到新条目, WebUI 可见。
				lc.restarts.Store(prev.restarts.Load() + 1)
				lc.setErr(prev.getErr())
			}
			live[c.Name] = lc
			go runOneSelfCapture(childCtx, cfg, lc, selfAttrib, ipNames, leakEngine)
			log.Printf("self-capture[%s]: started (oper=%s, wifi=%v, cell=%v, rx=%d)",
				c.Name, c.OperState, c.IsWiFi, c.IsCell, c.RxBytes)
		}

		pushState()
	}

	pokePath := filepath.Join(cfg.RunDir, "self_studio.poke")
	reloadFlagPath := filepath.Join(cfg.RunDir, "dpi_rules.reload")
	var lastReloadMtime int64

	handle := func(changes selfChange, periodic bool) {
		if ctx.Err() != nil {
			return
		}
		wasTracking := tracking
		reconcile(periodic)
		if ctx.Err() != nil {
			return
		}
		if changes&(selfCheck|selfRules) != 0 {
			reload := changes&selfRules != 0
			if st, err := os.Lstat(reloadFlagPath); err == nil && st.Mode().IsRegular() {
				mt := st.ModTime().UnixNano()
				reload = reload || mt != lastReloadMtime
				lastReloadMtime = mt
			}
			if reload {
				output.InvalidateRuleCache()
			}
		}
		var req os.FileInfo
		if changes&(selfCheck|selfStudio) != 0 {
			if st, err := os.Lstat(pokePath); err == nil && st.Mode().IsRegular() {
				req = st
			}
		}
		var synced bool
		if req != nil && ctx.Err() == nil {
			if tracking && selfFlagChanged(flagPath, tracking) {
				cancelAll()
			}
			if tracking {
				selfAttrib.SampleNow()
			}
			synced = (!tracking || labelSamples.Load() != nil) && flushLabelSamplesNow()
			if ctx.Err() != nil {
				return
			}
			selfAttrib.TriggerExpandNow()
			pushState()
		}
		if (wasTracking != tracking || req != nil) && onStatus != nil {
			onStatus()
		}
		if synced && ctx.Err() == nil {
			if err := output.UpdateStudioPoke(pokePath, req, func() error { return os.Remove(pokePath) }); err != nil && !os.IsNotExist(err) {
				log.Printf("self-capture: studio sync pending: %v", err)
			}
		}
	}

	// 首次同步也处理进程启动前已写下的工作台请求。停采后只等事件，
	// 监听失效期间由目录监听器已有的退避重试负责补查。
	handle(selfCheck, false)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			// 只发布句柄状态，避免 Open 失败通知反向触发无限重开。
			if tracking {
				handle(selfConfig, false)
				if tracking && ctx.Err() == nil {
					pushState()
					if onStatus != nil {
						onStatus()
					}
				}
			}
		case <-events.wake:
			handle(events.take(), false)
		case <-tick:
			handle(selfCheck, true)
		}
	}
}

func selfFlagChanged(path string, tracking bool) bool {
	return output.ControlFlagEnabled(path) != tracking
}

// runOneSelfCapture opens a single capture handle and pumps events through
// the self-attribution path. close(lc.done) on exit is unconditional so
// cancelSelected can wait deterministically.
//
// Failure modes:
//   - capture.Open fails (iface down between Discover and Open, no
//     permissions, etc) → log, set lc.lastErr, return.
//   - h.Run returns non-nil non-Canceled error (kernel drop, raw socket
//     EOF, etc) → log, set lc.lastErr, return.
//
// In all cases, the reconciler will see this iface still present in
// DiscoverSelfCandidates on the next tick and restart us — restarts
// counter bumps to make this visible in dpi_state.json.
func runOneSelfCapture(
	ctx context.Context,
	cfg Config,
	lc *liveCap,
	selfAttrib *output.SelfAttribAggregator,
	ipNames *output.IPNameTable,
	leakEngine *leakguard.Engine,
) {
	defer close(lc.done)
	defer lc.setOpen(false)
	if ctx.Err() != nil || !output.ControlFlagEnabled(filepath.Join(cfg.RunDir, "self_capture.enabled")) {
		return
	}

	h, err := openCaptureFn(capture.Options{
		Iface:       lc.iface,
		Snaplen:     cfg.Snaplen,
		RcvBufBytes: cfg.RcvBufBytes,
	})
	if err != nil {
		lc.setErr("open: " + err.Error())
		log.Printf("self-capture[%s]: open failed: %v", lc.iface, err)
		return
	}
	defer h.Close()
	if ctx.Err() != nil || !output.ControlFlagEnabled(filepath.Join(cfg.RunDir, "self_capture.enabled")) {
		return
	}
	lc.setErr("") // clear stale error on successful open
	if cfg.selfHandles != nil {
		cfg.selfHandles.Add(1)
		defer cfg.selfHandles.Add(-1)
	}
	lc.setOpen(true)
	lc.tunSelfIPs = detectSelfTUNIPv4s(lc.iface)

	// v5.6.0-rc3: log linkType so the right parser dispatch is visible
	// at a glance (rmnet=519 RawIP, tun=65534 None, wlan0=1 Ether).
	// Pre-rc3 we silently used the Ethernet parser on all interfaces;
	// that produced zero events on cellular because rmnet has no L2
	// header. If you see linkType=519 here and still pkts=0 below, the
	// kernel isn't delivering — try `ip link show <iface>` for state.
	if native, ok := h.(interface{ LinkType() int }); ok {
		log.Printf("self-capture[%s]: capture handle open (linkType=%d)", lc.iface, native.LinkType())
	}

	err = h.Run(ctx, func(ev capture.Event) {
		dispatchSelfCaptureEvent(ev, lc, selfAttrib, ipNames, leakEngine)
	})

	if err != nil && err != context.Canceled {
		lc.setErr("run: " + err.Error())
		log.Printf("self-capture[%s]: run ended with error: %v", lc.iface, err)
		// v5.12: restarts 改由 reconcile 在真正重启时 +1(见上), 这里不再加,
		// 否则 Run 出错的情况会被计两次。
	} else {
		log.Printf("self-capture[%s]: run ended cleanly", lc.iface)
	}
}

var procNetTCPPaths = []string{"/proc/net/tcp", "/proc/net/tcp6"}

func dispatchSelfCaptureEvent(
	ev capture.Event,
	lc *liveCap,
	selfAttrib *output.SelfAttribAggregator,
	ipNames *output.IPNameTable,
	leakEngine *leakguard.Engine,
) {
	if lc != nil {
		lc.packets.Add(1)
		if ev.Bytes > 0 {
			lc.rxBytes.Add(uint64(ev.Bytes))
		}
	}

	switch ev.Kind {
	case capture.EventTLSClientHello:
		if lc != nil {
			lc.tlsEvents.Add(1)
		}
		if ev.TLS.Partial || output.IsECHOuterHost(ev.TLS.SNI) {
			return
		}
		dstIP := ""
		if len(ev.DstIP) > 0 {
			dstIP = ev.DstIP.String()
		}
		if ipNames != nil && dstIP != "" {
			ipNames.RecordConnName(dstIP, ev.TLS.SNI, output.IPNameSrcSNI, ev.Time, output.SelfCaptureScope)
		}
		if selfAttrib == nil {
			return
		}
		selfAttrib.QueueSelfTLS(ev.SrcIP.String(), ev.SrcPort, output.LabelSampleInput{
			Time:    ev.Time,
			SNI:     ev.TLS.SNI,
			JA4:     ev.TLS.JA4,
			ALPNs:   ev.TLS.ALPN,
			DPort:   int(ev.DstPort),
			QUIC:    ev.TLS.IsQUIC,
			QTP:     ev.TLS.QTP,
			ECH:     ev.TLS.ECH,
			Partial: ev.TLS.Partial,
			RIP:     dstIP,
		})

	case capture.EventHTTP:
		if ev.HTTP == nil || len(ev.HTTP.RawPayload) == 0 {
			return
		}
		var srcIP, dstIP string
		if len(ev.SrcIP) > 0 {
			srcIP = ev.SrcIP.String()
		}
		if len(ev.DstIP) > 0 {
			dstIP = ev.DstIP.String()
		}

		domainHost := ev.HTTP.Host
		if domainHost != "" && ipNames != nil && dstIP != "" {
			ipNames.RecordConnName(dstIP, domainHost, output.IPNameSrcHTTP, ev.Time, output.SelfCaptureScope)
		}
		if domainHost == "" && ipNames != nil && dstIP != "" {
			if e, ok := ipNames.LookupForClient(dstIP, output.SelfCaptureScope, ev.Time); ok && e.Name != "" {
				domainHost = e.Name
			}
		}
		// Drop in-stack 198.18.0.0/15 TUN gateway/redirect loopback traffic, or FakeIP packets lacking a domain Host.
		if isFakeIPInStackLoopback(ev.SrcIP, ev.DstIP, ev.DstPort, lc) ||
			(isFakeIPBenchmarkNetIP(ev.DstIP) && domainHost == "") {
			return
		}

		dstHost := domainHost
		if dstHost == "" {
			dstHost = ev.HTTP.RawHost
		}
		if dstHost == "" {
			dstHost = dstIP
		}

		uid := -1
		var pkg, appName string
		if selfAttrib != nil {
			uAttr, pAttr, okAttr := selfAttrib.LookupFlowUID(srcIP, ev.SrcPort, dstIP, ev.DstPort, false)
			if !okAttr || selfAttrib.IsFlywheelExcludedUID(uAttr) {
				if uProc, found := lookupProcTCPUID(ev.SrcPort, ev.DstIP, ev.DstPort, ev.SrcIP); found {
					if !okAttr {
						uid = uProc
					} else if uProc > 0 && !selfAttrib.IsFlywheelExcludedUID(uProc) {
						uid = uProc
					} else {
						uid, pkg = uAttr, pAttr
					}
				} else if okAttr {
					uid, pkg = uAttr, pAttr
				}
			} else {
				uid, pkg = uAttr, pAttr
			}
			if uid > 0 {
				resolvedPkg, resolvedLabel := selfAttrib.DisplayForUID(uid)
				if pkg == "" {
					pkg = resolvedPkg
				}
				appName = resolvedLabel
				if ev.HTTP.Host != "" {
					selfAttrib.ObserveSNI(uid, ev.HTTP.Host, ev.Time.Unix())
				}
			}
		} else if uProc, found := lookupProcTCPUID(ev.SrcPort, ev.DstIP, ev.DstPort, ev.SrcIP); found {
			uid = uProc
		}

		if leakEngine != nil {
			leakEngine.Submit(leakguard.PacketInput{
				Time:       ev.Time,
				Origin:     leakguard.OriginHost,
				UID:        uid,
				Pkg:        pkg,
				AppName:    appName,
				ClientIP:   srcIP,
				DstIP:      dstIP,
				SrcPort:    ev.SrcPort,
				DstPort:    ev.DstPort,
				Method:     ev.HTTP.Method,
				Path:       ev.HTTP.Path,
				DstHost:    dstHost,
				UserAgent:  ev.HTTP.UserAgent,
				RawPayload: ev.HTTP.RawPayload,
			})
		}

	case capture.EventDNS:
		if lc != nil {
			lc.dnsEvents.Add(1)
		}
		if ipNames != nil && ev.DNS.IsResponse {
			if len(ev.DNS.Records) > 0 {
				ipNames.RecordDNSAnswers(ev.DNS.QName, ev.DNS.Records, ev.Time, output.SelfCaptureScope)
			} else if len(ev.DNS.Answers) > 0 {
				ipNames.RecordDNS(ev.DNS.QName, ev.DNS.Answers, ev.DNS.TTL, ev.Time, output.SelfCaptureScope)
			}
		}
	}
}

func isFakeIPBenchmarkNetIP(ip net.IP) bool {
	v4 := ip.To4()
	return len(v4) == 4 && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func isIPv4Exact(ip net.IP, a, b, c, d byte) bool {
	v4 := ip.To4()
	return len(v4) == 4 && v4[0] == a && v4[1] == b && v4[2] == c && v4[3] == d
}

func detectSelfTUNIPv4s(ifaceName string) []net.IP {
	if ifaceName == "" {
		return nil
	}
	ifc, err := net.InterfaceByName(ifaceName)
	if err != nil || ifc == nil {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil || len(addrs) == 0 {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if v4 := ip.To4(); len(v4) == 4 && isFakeIPBenchmarkNetIP(v4) {
			cp := make(net.IP, 4)
			copy(cp, v4)
			out = append(out, cp)
		}
	}
	return out
}

func isFakeIPInStackLoopback(srcIP, dstIP net.IP, dstPort uint16, lc *liveCap) bool {
	if !isFakeIPBenchmarkNetIP(dstIP) {
		return false
	}
	if lc != nil && lc.hasTUNSelfIP(dstIP) {
		return true
	}
	if isIPv4Exact(dstIP, 198, 18, 0, 1) {
		return true
	}
	if isIPv4Exact(dstIP, 198, 19, 0, 1) && isIPv4Exact(srcIP, 198, 19, 0, 2) {
		return true
	}
	if isFakeIPBenchmarkNetIP(srcIP) {
		if srcIP.To4().Equal(dstIP.To4()) {
			return true
		}
		if dstPort != 80 && dstPort != 8080 {
			return true
		}
	}
	return false
}

const (
	procTCPScanMinInterval = 200 * time.Millisecond
	procTCPRescanCooldown  = 30 * time.Millisecond
	procTCPMissNegCacheTTL = 2 * time.Second
	procTCPMissNegCacheMax = 1024
	procTCPScanMaxRows     = 4096
)

type procTCPRow struct {
	lIP   net.IP
	lPort uint16
	rPort uint16
	rIP   net.IP
	uid   int
}

var (
	procTCPScanMu       sync.Mutex
	lastProcTCPScanAt   time.Time
	lastProcTCPPathsKey string
	lastProcTCPRows     []procTCPRow
	procTCPMissUntil    map[string]time.Time
)

func extractNAT64IPv4(ip net.IP) net.IP {
	p16 := ip.To16()
	if len(p16) != 16 || p16[0] != 0x00 || p16[1] != 0x64 || p16[2] != 0xff || p16[3] != 0x9b {
		return nil
	}
	wellKnown := p16[4] == 0 && p16[5] == 0 && p16[6] == 0 && p16[7] == 0 &&
		p16[8] == 0 && p16[9] == 0 && p16[10] == 0 && p16[11] == 0
	localUse := p16[4] == 0 && p16[5] == 1
	if wellKnown || localUse {
		return net.IPv4(p16[12], p16[13], p16[14], p16[15])
	}
	return nil
}

func canonProcRemoteIPKey(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if n4 := extractNAT64IPv4(ip); n4 != nil {
		return n4.String()
	}
	return ip.String()
}

func sameProcRemoteIP(a, b net.IP) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	if a.Equal(b) {
		return true
	}
	if a4 := extractNAT64IPv4(a); a4 != nil && a4.Equal(b) {
		return true
	}
	if b4 := extractNAT64IPv4(b); b4 != nil && b4.Equal(a) {
		return true
	}
	return false
}

func isClosingOrWaitTCPStateHex(st string) bool {
	switch strings.ToUpper(strings.TrimSpace(st)) {
	case "04", "05", "06", "07", "0B", "0C":
		return true
	default:
		return false
	}
}

func scanProcTCPRowsLocked(paths []string) []procTCPRow {
	rows := make([]procTCPRow, 0, 128)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 8 {
				continue
			}
			st := strings.ToUpper(fields[3])
			if st == "0A" {
				continue
			}
			lIP, lPort, ok1 := parseProcHexAddrPort(fields[1])
			rIP, rPort, ok2 := parseProcHexAddrPort(fields[2])
			if !ok1 || !ok2 || len(rIP) == 0 || rIP.IsUnspecified() {
				continue
			}
			u, uerr := strconv.Atoi(fields[7])
			if uerr != nil || u < 0 {
				continue
			}
			hasInode := len(fields) >= 10
			var inode uint64
			if hasInode {
				inode, _ = strconv.ParseUint(fields[9], 10, 64)
			}
			// Drop half-closed/waiting (04/05/06/07/0B/0C) orphan sockets where kernel released uid=0 or inode=0.
			if isClosingOrWaitTCPStateHex(st) && (u == 0 || (hasInode && inode == 0)) {
				continue
			}
			if hasInode && inode == 0 {
				continue
			}
			rows = append(rows, procTCPRow{
				lIP:   lIP,
				lPort: lPort,
				rPort: rPort,
				rIP:   rIP,
				uid:   u,
			})
			if len(rows) > procTCPScanMaxRows {
				_ = f.Close()
				return nil
			}
		}
		_ = f.Close()
		if sc.Err() != nil {
			return nil
		}
	}
	return rows
}

func clearProcTCPRows() {
	procTCPScanMu.Lock()
	defer procTCPScanMu.Unlock()
	lastProcTCPRows = nil
	lastProcTCPScanAt = time.Time{}
	procTCPMissUntil = nil
}

func matchProcTCPRows(rows []procTCPRow, srcPort uint16, dstIP net.IP, dstPort uint16, src ...net.IP) (int, bool) {
	owner := -1
	for _, row := range rows {
		if row.rPort != dstPort || row.lPort != srcPort || !sameProcRemoteIP(row.rIP, dstIP) {
			continue
		}
		if len(src) > 0 && len(src[0]) > 0 && !row.lIP.Equal(src[0]) {
			continue
		}
		if owner >= 0 && owner != row.uid {
			return 0, false
		}
		owner = row.uid
	}
	if owner < 0 {
		return 0, false
	}
	return owner, true
}

func lookupProcTCPUID(srcPort uint16, dstIP net.IP, dstPort uint16, src ...net.IP) (int, bool) {
	if srcPort == 0 || dstPort == 0 || len(dstIP) == 0 {
		return 0, false
	}
	paths := append([]string(nil), procNetTCPPaths...)
	pathsKey := strings.Join(paths, "\x00")
	missKey := strconv.Itoa(int(srcPort)) + "|" + canonProcRemoteIPKey(dstIP) + "|" + strconv.Itoa(int(dstPort))
	if len(src) > 0 {
		missKey += "|" + src[0].String()
	}
	now := time.Now()

	procTCPScanMu.Lock()
	if pathsKey != lastProcTCPPathsKey {
		lastProcTCPRows = nil
		lastProcTCPScanAt = time.Time{}
		lastProcTCPPathsKey = pathsKey
		procTCPMissUntil = nil
	}

	if !lastProcTCPScanAt.IsZero() && !now.Before(lastProcTCPScanAt) && now.Sub(lastProcTCPScanAt) < procTCPScanMinInterval {
		if u, ok := matchProcTCPRows(lastProcTCPRows, srcPort, dstIP, dstPort, src...); ok {
			procTCPScanMu.Unlock()
			return u, true
		}
	}

	if procTCPMissUntil != nil {
		if exp, exists := procTCPMissUntil[missKey]; exists {
			if now.Before(exp) {
				procTCPScanMu.Unlock()
				return 0, false
			}
			delete(procTCPMissUntil, missKey)
		}
	}

	didRescan := false
	if lastProcTCPScanAt.IsZero() || now.Sub(lastProcTCPScanAt) >= procTCPRescanCooldown || now.Before(lastProcTCPScanAt) {
		lastProcTCPRows = scanProcTCPRowsLocked(paths)
		lastProcTCPScanAt = now
		didRescan = true
	}
	rows := lastProcTCPRows
	u, ok := matchProcTCPRows(rows, srcPort, dstIP, dstPort, src...)
	if !ok && didRescan {
		if procTCPMissUntil == nil {
			procTCPMissUntil = make(map[string]time.Time, 64)
		} else if len(procTCPMissUntil) >= procTCPMissNegCacheMax {
			for k, exp := range procTCPMissUntil {
				if !now.Before(exp) {
					delete(procTCPMissUntil, k)
				}
			}
			if len(procTCPMissUntil) >= procTCPMissNegCacheMax {
				clear(procTCPMissUntil)
			}
		}
		procTCPMissUntil[missKey] = now.Add(procTCPMissNegCacheTTL)
	}
	procTCPScanMu.Unlock()

	return u, ok
}

func parseProcHexAddrPort(s string) (net.IP, uint16, bool) {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 || colon+1 >= len(s) {
		return nil, 0, false
	}
	p64, err := strconv.ParseUint(s[colon+1:], 16, 16)
	if err != nil {
		return nil, 0, false
	}
	rawHex := s[:colon]
	switch len(rawHex) {
	case 8:
		var b [4]byte
		if _, herr := hex.Decode(b[:], []byte(rawHex)); herr != nil {
			return nil, 0, false
		}
		return net.IPv4(b[3], b[2], b[1], b[0]), uint16(p64), true
	case 32:
		var raw [16]byte
		if _, herr := hex.Decode(raw[:], []byte(rawHex)); herr != nil {
			return nil, 0, false
		}
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			off := w * 4
			ip[off] = raw[off+3]
			ip[off+1] = raw[off+2]
			ip[off+2] = raw[off+1]
			ip[off+3] = raw[off]
		}
		return ip, uint16(p64), true
	default:
		return nil, 0, false
	}
}
