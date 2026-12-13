package main

import (
	jsonv2 "encoding/json/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"hnc.io/dpid/output"
)

// 累计榜和指数平滑值都可能跨越热点重绑。黑匣子只接受当前会话内
// 同一 MAC、同一五元组的明文 SNI 规则命中，并要求连接表实测速率。
type blackboxApp struct {
	id, name string
	up, down float64 // 连接表为 bit/s，设备速率为 byte/s
	until    int64
}

func (a blackboxApp) covers(r rateOut, now time.Time) bool {
	if a.id == "" || now.Unix() > a.until {
		return false
	}
	// 一个心跳不能解释同设备的大流量。两个采样周期不同，按方向取交集。
	rx, tx := float64(r.rxBps), float64(r.txBps)
	return min(a.down/8, rx)+min(a.up/8, tx) > (rx+tx)/2
}

// 200ms 飞行记录复用同一轮连接表的计算结果。任一输入文件被替换即失效。
type blackboxAppSnapshot struct {
	at                           time.Time
	devices, dpi, flows, hotspot os.FileInfo
	apps                         map[string]blackboxApp
}

func (s *server) blackboxCurrentApps(now time.Time, devices os.FileInfo) map[string]blackboxApp {
	// 只借用其他消费者已经发布的只读快照。不能从采样线程触发
	// conntrack 扫描、打开计数开关，或等待正在进行的内核读操作。
	if !ctState.mu.TryLock() {
		return nil
	}
	sn := ctState.snap
	ctState.mu.Unlock()
	if sn == nil || !sn.readable || !sn.acct || sn.partial || sn.err != "" || len(sn.entries) == 0 ||
		now.Before(sn.at) || now.Sub(sn.at) >= conntrackEffectiveTTL(monoNowNs()) {
		return nil
	}
	run := filepath.Join(s.hncDir, "run")
	raw, dpi, err := s.jsonCache.readSnapshot(filepath.Join(run, "dpi_state.json"), false)
	if err != nil || normalizeDPIState(raw, now)["capture_available"] != true {
		return nil
	}
	root, _ := raw.(map[string]any)
	path := filepath.Join(run, "dpi_flows.json")
	flows, err := statusFileInfo(path, fpFlowsMaxBytes)
	if err != nil {
		return nil
	}
	hotspot, err := statusFileInfo(filepath.Join(run, "hnc_state"), 128)
	if err != nil {
		return nil
	}
	if old := globalJitterBlackbox.appSnapshot.Load(); old != nil && old.at.Equal(sn.at) &&
		sameStatusFile(old.devices, devices) && sameStatusFile(old.dpi, dpi) &&
		sameStatusFile(old.flows, flows) && sameStatusFile(old.hotspot, hotspot) {
		return old.apps
	}
	state := readLiveHotspotState(s.hncDir)
	if state.iface == "" || state.iface != root["interface"] {
		return nil
	}
	b, _, err := readRegularSnapshot(path, flows, fpFlowsMaxBytes)
	var log struct {
		Schema int `json:"schema"`
		fpFlowFile
	}
	// 必须使用原始 int64 纳秒代次，禁止通过 float64 截断或忽略未知来源标记。
	if err != nil || jsonv2.Unmarshal(b, &log, jsonv2.RejectUnknownMembers(true)) != nil || log.Schema != 1 ||
		log.Boot <= 0 || log.Session/1e9 < log.Boot || log.Session > sn.at.UnixNano() ||
		log.GeneratedAt < log.Session/1e9 || log.GeneratedAt > now.Unix() || !validFlowSample(log.GeneratedAt, now.Unix()) {
		return nil
	}
	// FlowLog 和 Writer 在同一进程连续创建，两处计时取整可相差一秒。
	generated, _ := evidenceInteger(root["generated_at"])
	uptime, ok := evidenceInteger(root["uptime_s"])
	if !ok || uptime < 0 || generated > now.Unix() || generated-uptime < log.Boot-1 || generated-uptime > log.Boot+1 {
		return nil
	}

	var apps map[string]blackboxApp
	if len(log.Flows) > 0 {
		owners := make(map[string]string)
		clients, _ := root["clients"].(map[string]any)
		for mac, ips := range s.currentDeviceIPs(now) {
			// 空地址的累计画像不能由 devices.json 的旧租约补回。
			profile, _ := clients[mac].(map[string]any)
			seen, _ := evidenceInteger(profile["last_seen"])
			if profile["client_mac"] != mac || seen < log.Session/1e9 || seen > generated || !freshDPIObservation(seen, now.Unix()) {
				continue
			}
			others, _ := profile["client_ips"].([]any)
			for _, ip := range ips {
				if profile["client_ip"] == ip || slices.Contains(others, any(ip)) {
					owners[ip] = mac
				}
			}
		}
		apps = blackboxFlowApps(sn, log.fpFlowFile, owners, now)
	}
	globalJitterBlackbox.appSnapshot.Store(&blackboxAppSnapshot{at: sn.at, devices: devices, dpi: dpi, flows: flows, hotspot: hotspot, apps: apps})
	return apps
}

func blackboxFlowApps(sn *ctSnapshot, log fpFlowFile, owners map[string]string, now time.Time) map[string]blackboxApp {
	matches := make(map[string]blackboxApp, len(log.Flows))
	for _, r := range log.Flows {
		if owners[r.CIP] == "" {
			continue
		}
		// 同五元组可以被复用。后一条即使无 SNI，也不能让先前的命中继续解释本轮流量。
		k := output.FlowKey(r.Proto, r.CIP, r.Sport, r.DIP, r.Dport)
		_, duplicate := matches[k]
		matches[k] = blackboxApp{}
		mac := strings.ToLower(r.MAC)
		if duplicate || !validMAC(mac) || isSimMAC(mac) || owners[r.CIP] != mac ||
			r.Seq <= 0 || r.Seq > log.Seq || r.Ts < log.Session/1e9 || r.Ts > sn.at.Unix() ||
			r.Ts > log.GeneratedAt || !validFlowSample(r.Ts, now.Unix()) {
			continue
		}
		if r.JA4 == "" || r.ECHOuter || output.IsECHBlindOrOuterSNI(r.SNI, false) || !validAppID(r.App) ||
			strings.HasPrefix(r.App, "_") || strings.TrimSpace(r.AppName) == "" || appTier(r.Category) != tierApp {
			continue
		}
		dst, err := netip.ParseAddr(r.DIP)
		if err != nil || !dst.IsGlobalUnicast() || dst.IsPrivate() || (r.Proto != "tcp" && r.Proto != "udp") {
			continue
		}
		matches[k] = blackboxApp{id: r.App, name: r.AppName, until: r.Ts + output.FlowLogMaxAgeSec}
	}
	if len(matches) == 0 {
		return nil
	}
	totals := make(map[string]float64)
	byMAC := make(map[string]map[string]blackboxApp)
	for i := range sn.entries {
		e := &sn.entries[i]
		mac := owners[e.Src]
		if mac == "" {
			continue
		}
		k := e.key()
		up, down := sn.upBps[k], sn.dnBps[k]
		if up+down <= 0 {
			continue
		}
		totals[mac] += up + down
		a := matches[k]
		if a.id == "" || !e.Acct || e.Unrepl {
			continue
		}
		delete(matches, k)
		if byMAC[mac] == nil {
			byMAC[mac] = make(map[string]blackboxApp)
		}
		if prev, ok := byMAC[mac][a.id]; ok {
			a.up, a.down = prev.up, prev.down
			a.until = min(a.until, prev.until)
		}
		a.up += up
		a.down += down
		byMAC[mac][a.id] = a
	}
	// 未识别的连接也占分母。没有唯一占多数的应用就留空。
	out := make(map[string]blackboxApp)
	for mac, apps := range byMAC {
		for _, a := range apps {
			if a.up+a.down > totals[mac]/2 {
				out[mac] = a
			}
		}
	}
	return out
}
