package main

import (
	"math"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 设备发布表的累计值可能是数秒前的样本。按需核验使用和守护进程相同的
// 双栈统计入口，整表只查一次。期间前后各读一次相关方向的队列，得到该次
// 设备采样时队列计数所在的上下界。任何读取失败都不能用发布表旧值补零。
type dpCoverageFrame struct {
	started, finished time.Time
	byIP              map[string][2]uint64
	down, up          map[string]TCClassStats
}

func dpCounterOwners(devices map[string]any, now time.Time) map[string]string {
	owners := make(map[string]string)
	for mac, raw := range devices {
		dev, _ := raw.(map[string]any)
		ip := dpJSONString(dev["ip"])
		if ip == "" || !dpInferDeviceOnline(dev, now.Unix()) {
			continue
		}
		if _, seen := owners[ip]; seen {
			owners[ip] = ""
		} else {
			owners[ip] = canonMAC(mac)
		}
	}
	return owners
}

func dpCounterRows(raw string) map[string][2]uint64 {
	if len(raw) > 4<<20 {
		return nil
	}
	out := make(map[string][2]uint64)
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			return nil
		}
		ip, e := netip.ParseAddr(f[0])
		rx, er := strconv.ParseUint(f[1], 10, 63)
		tx, et := strconv.ParseUint(f[2], 10, 63)
		if _, dup := out[f[0]]; dup || e != nil || !ip.Is4() || er != nil || et != nil {
			return nil
		}
		out[f[0]] = [2]uint64{rx, tx}
	}
	return out
}

func dpCaptureCoverage(env *dpVerifyEnv, specs []dpControlledSpec, h *dpReadHealth, down, up string, started time.Time) {
	if h.devicesUnavailable || h.rulesUnavailable || env.RunCmd == nil {
		return
	}
	needD, needU := false, false
	for _, sp := range specs {
		if sp.coverageEligible() && h.counterOwners[sp.ip] == sp.mac {
			needD = needD || sp.downMbps > 0 || sp.sqmEnabled
			needU = needU || sp.upMbps > 0
		}
	}
	if !needD && !needU {
		return
	}
	raw, err := dpRunQuickErr(env, "sh", filepath.Join(env.HNCDir, "bin", "iptables_manager.sh"), "stats_all")
	if err != nil {
		return
	}
	f := &dpCoverageFrame{started: started, byIP: dpCounterRows(raw)}
	if len(f.byIP) == 0 {
		return
	}
	if needD && h.downIndex > 0 {
		f.down, _, _ = dpCollectHTBStats(env, down, true)
	}
	if needU && h.upIndex > 0 {
		f.up, _, _ = dpCollectHTBStats(env, up, true)
	}
	f.finished = env.Now()
	if f.finished.Before(started) || f.finished.Sub(started) > dpCmdTimeout {
		return
	}
	// 共享期间同一地址可能重新分配。旧规则中的 IP 不能证明当前归属。
	after := dpCounterOwners(dpReadJSONMap(env, filepath.Join(env.HNCDir, "data", "devices.json")), f.finished)
	for ip := range f.byIP {
		if after[ip] == "" || h.counterOwners[ip] != after[ip] {
			delete(f.byIP, ip)
		}
	}
	h.coverage = f
}

func (sp dpControlledSpec) coverageEligible() bool {
	return sp.online && sp.ip != "" && !sp.blacklisted && !sp.pendingSync && !sp.delayEnabled && !sp.appQoS && len(sp.appLimits) == 0 && (sp.limitEnabled || sp.sqmEnabled)
}

type dpDevByteSnap struct {
	start, end                       time.Time
	total, before, after, generation uint64
}

type dpCoverage struct {
	direction        string
	ready, low       bool
	device, queueMax uint64
}

func (f *dpCoverageFrame) observe(snaps *dpVerifySnapshotStore, sensor, ip, cid string, up bool, initial TCClassStats, queueReady bool) dpCoverage {
	if f == nil {
		return dpCoverage{}
	}
	totals, exists := f.byIP[ip]
	if !exists {
		return dpCoverage{}
	}
	key, dir, total := sensor+"|rx", "下行", totals[0]
	after, ok := f.down[cid]
	if up {
		key, dir, total = sensor+"|tx", "上行", totals[1]
		after, ok = f.up[cid]
	}
	if !ok || initial.BytesUnavailable || after.BytesUnavailable || initial.ParentID != after.ParentID || initial.CeilKbps != after.CeilKbps || initial.SentBytes > after.SentBytes {
		return dpCoverage{}
	}
	snaps.mu.Lock()
	defer snaps.mu.Unlock()
	var prev dpDevByteSnap
	if snaps.previous != nil {
		prev = snaps.previous.devSnaps[key]
	}
	cur := dpDevByteSnap{start: f.started, end: f.finished, total: total, before: initial.SentBytes, after: after.SentBytes, generation: prev.generation}
	if len(snaps.devSnaps) >= dpSampleMax {
		clear(snaps.devSnaps)
	}
	// 代次键已含接口、地址、策略及父类。任一计数回退、失去基线或窗口重叠
	// 都只建立本方向的新基线，绝不把复位前的差分带入下一帧。
	if !queueReady || prev.start.IsZero() || cur.start.Sub(prev.end) < 50*time.Millisecond || cur.end.Sub(prev.start) > dpSampleLifetime || cur.total < prev.total || cur.before < prev.after {
		cur.generation++
	}
	snaps.devSnaps[key] = cur
	if cur.generation != prev.generation {
		return dpCoverage{}
	}
	d := dpCoverage{direction: dir, device: cur.total - prev.total, queueMax: cur.after - prev.before, ready: true}
	// 只在整个可能区间都低于阈值时告警。跨越阈值时显示待定，不误报。
	if d.device >= dpBypassWindowMinBytes {
		limit := (d.device/10)*3 + (d.device%10*3+9)/10
		d.low = d.queueMax < limit
		if !d.low && cur.before-prev.after < limit {
			d.ready = false
		}
	}
	return d
}

func (d dpCoverage) ratio() float64 {
	if !d.ready || d.device == 0 {
		return 0
	}
	return math.Round(min(1.0, float64(d.queueMax)/float64(d.device))*1000) / 1000
}
