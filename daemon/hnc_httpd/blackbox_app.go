package main

import (
	jsonv2 "encoding/json/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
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

// 不同应用可以占用同一设备的两个方向。等到确定突刺原因后再选择应用。
type blackboxLeaders struct{ up, down blackboxApp }

func (in BlackboxTickInput) selectBlackboxApp(device *BlackboxDeviceSample, cause string) {
	snap := in.appEvidence
	if snap == nil {
		return
	}
	at := in.rateSamples[device.MAC].ts
	if at.Before(snap.start) || at.After(in.Now) {
		return
	}
	leaders := snap.apps[device.MAC]
	app, rate := leaders.down, rateOut{rxBps: device.RxBps}
	if cause == BlackboxDimUplinkSaturated || cause != BlackboxDimDeviceHog && device.TxBps > device.RxBps {
		app, rate = leaders.up, rateOut{txBps: device.TxBps}
	}
	if app.covers(rate, in.Now) {
		device.ActiveAppID, device.ActiveAppName = app.id, app.name
	}
}

// 200ms 飞行记录复用同一轮连接表的计算结果。单独按握手文件身份复用解码结果，
// 包括格式错误的文件，避免在没有新握手时反复解析整个环形日志。
type blackboxAppSnapshot struct {
	start, at                    time.Time
	ownersUntil                  int64
	devices, dpi, flows, hotspot os.FileInfo
	log                          *fpFlowFile
	apps                         map[string]blackboxLeaders
}

func (s *server) blackboxCurrentApps(now time.Time, devices os.FileInfo, devs map[string]any) *blackboxAppSnapshot {
	// 只借用其他消费者已经发布的只读快照。不能从采样线程触发
	// conntrack 扫描、打开计数开关，或等待正在进行的内核读操作。
	if !ctState.mu.TryLock() {
		return nil
	}
	sn := ctState.snap
	ctState.mu.Unlock()
	if sn == nil || !sn.readable || !sn.acct || sn.partial || sn.err != "" || len(sn.entries) == 0 ||
		sn.deltaStart.IsZero() || !sn.deltaStart.Before(sn.at) || now.Before(sn.at) || now.Sub(sn.at) >= conntrackEffectiveTTL(monoNowNs()) {
		return nil
	}
	run := filepath.Join(s.hncDir, "run")
	raw, dpi, err := s.jsonCache.readSnapshot(filepath.Join(run, "dpi_state.json"), false)
	if err != nil || normalizeDPIState(raw, now)["capture_available"] != true {
		return nil
	}
	root, _ := raw.(map[string]any)
	if !sessionMatches(dpiSession(s.hncDir), root["hotspot_session_ns"]) {
		return nil
	}
	path := filepath.Join(run, "dpi_flows.json")
	flows, err := statusFileInfo(path, fpFlowsMaxBytes)
	if err != nil || !runfs.ValidRegular(flows) {
		return nil
	}
	hotspot, err := statusFileInfo(filepath.Join(run, "hnc_state"), 128)
	if err != nil {
		return nil
	}
	old := globalJitterBlackbox.appSnapshot.Load()
	sameLog := old != nil && sameStatusFile(old.flows, flows)
	if sameLog && (old.ownersUntil == 0 || now.Unix() <= old.ownersUntil) && old.at.Equal(sn.at) && old.start.Equal(sn.deltaStart) &&
		sameStatusFile(old.devices, devices) && sameStatusFile(old.dpi, dpi) && sameStatusFile(old.hotspot, hotspot) {
		if len(old.apps) == 0 {
			return nil
		}
		return old
	}
	next := &blackboxAppSnapshot{at: sn.at, start: sn.deltaStart, devices: devices, dpi: dpi, flows: flows, hotspot: hotspot}
	if sameLog {
		next.log = old.log
	} else {
		b, err := runfs.ReadRegularTail(path, flows, fpFlowsMaxBytes)
		if err != nil {
			return nil
		}
		var file struct {
			Schema int `json:"schema"`
			fpFlowFile
		}
		if jsonv2.Unmarshal(b, &file, jsonv2.RejectUnknownMembers(true)) == nil && file.Schema == 1 && len(file.Flows) <= 1024 {
			next.log = &file.fpFlowFile
		}
	}
	// 即使当前没有命中也保存此次读取结果，文件替换或连接采样更新立即重判。
	defer globalJitterBlackbox.appSnapshot.Store(next)
	log := next.log
	generated, _ := evidenceInteger(root["generated_at"])
	// 使用字符串校验纳秒代次。休眠或校时会让 uptime 与墙钟发生偏移。
	if log == nil || len(log.Flows) == 0 || log.Boot <= 0 || log.Session/1e9 < log.Boot ||
		root["hotspot_session_ns"] != strconv.FormatInt(log.Session, 10) || log.Session > sn.deltaStart.UnixNano() ||
		generated > now.Unix() || log.GeneratedAt < log.Session/1e9 || log.GeneratedAt > now.Unix() || !validFlowSample(log.GeneratedAt, now.Unix()) {
		return nil
	}
	if state := readLiveHotspotState(s.hncDir); state.iface == "" || state.iface != root["interface"] {
		return nil
	}
	clients, _ := root["clients"].(map[string]any)
	owners := blackboxOwners(devs, clients, log.Session/1e9, generated, now.Unix())
	next.apps = blackboxFlowApps(sn, *log, owners, now)
	for mac := range next.apps {
		row, _ := devs[mac].(map[string]any)
		profile, _ := clients[mac].(map[string]any)
		seen, _ := evidenceInteger(row["last_seen"])
		dpiSeen, _ := evidenceInteger(profile["last_seen"])
		until := min(seen+activityOnlineWindow, dpiSeen+output.ClientIPWindowSec)
		if next.ownersUntil == 0 || next.ownersUntil > until {
			next.ownersUntil = until
		}
	}
	return next
}

// 只对比本帧已读取的设备目录和当前 DPI 地址，不在 200ms 采样线程访问 SHM 慢路径。
// 任一表缺失、离线或多设备声明同一地址，都不用于应用归属。
func blackboxOwners(devs, clients map[string]any, session, generated, now int64) map[string]string {
	claims := func(rows map[string]any, isDPI bool) map[string]string {
		out := make(map[string]string)
		for k, v := range rows {
			d, _ := v.(map[string]any)
			mac := k
			seen, _ := evidenceInteger(d["last_seen"])
			if seen < session || !validMAC(mac) || isSimMAC(mac) {
				continue
			}
			keys := []string{"ip", "ipv6", "ip6", "ips", "client_ips"}
			if isDPI {
				if d["client_mac"] != mac || seen > generated || !freshDPIObservation(seen, now) {
					continue
				}
				keys = []string{"client_ip", "client_ips"}
			} else if d["sim"] == true || !isDeviceEntryOnline(d, asString(d["ip"]), now, false) || (d["mac"] != nil && !strings.EqualFold(asString(d["mac"]), mac)) {
				continue
			}
			add := func(raw any) {
				ip, err := netip.ParseAddr(asString(raw))
				if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
					return
				}
				addr := ip.Unmap().String()
				if old, ok := out[addr]; ok && old != mac {
					out[addr] = ""
				} else {
					out[addr] = mac
				}
			}
			for _, key := range keys {
				switch value := d[key].(type) {
				case string:
					add(value)
				case []any:
					for _, item := range value {
						add(item)
					}
				}
			}
		}
		return out
	}
	owners := claims(devs, false)
	dpi := claims(clients, true)
	for ip, mac := range owners {
		if mac == "" || mac != dpi[ip] {
			delete(owners, ip)
		}
	}
	return owners
}

func blackboxFlowApps(sn *ctSnapshot, log fpFlowFile, owners map[string]string, now time.Time) map[string]blackboxLeaders {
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
			r.Ts <= sn.counters[k].after || r.Ts > log.GeneratedAt || !validFlowSample(r.Ts, now.Unix()) {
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
	totals := make(map[string]struct{ up, down float64 })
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
		total := totals[mac]
		total.up += up
		total.down += down
		totals[mac] = total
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
	out := make(map[string]blackboxLeaders)
	for mac, apps := range byMAC {
		var leaders blackboxLeaders
		for _, a := range apps {
			if a.up > totals[mac].up/2 {
				leaders.up = a
			}
			if a.down > totals[mac].down/2 {
				leaders.down = a
			}
		}
		if leaders.up.id != "" || leaders.down.id != "" {
			out[mac] = leaders
		}
	}
	return out
}
