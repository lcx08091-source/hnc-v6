package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// 同一轮写入和读回使用同一份档位及各下游的校准值。
// fd 由 NativeFullRestoreV6 持有，设备类和应用子树共用。
type nativeRestoreHTB struct {
	dir     string
	fd      int
	qos     tcQoSConfig
	scale   map[int]int
	tick    float64
	aqmMode string
}

func clearRestorePolice(dir, name string, mid int) error {
	if err := v6ClearIngressPoliceFn(dir, name, mid); err != nil {
		return err
	}
	return checkDevicePolice(dir, name, "", "", mid, 0)
}

// 只清理已证实归属且不再需要的类和 police。子类归属还要交给应用回执核对。
func (tc *nativeRestoreHTB) cleanup(p *nativeRestoreProgress, ports nativeRestorePorts, plan *nativeRestorePlan) map[uint16]uint16 {
	down := make(map[uint16]bool)
	up := make(map[uint16]bool)
	children := make(map[uint16]uint16)
	for _, d := range plan.devices {
		down[d.minor] = true
		if d.needsUplink() {
			up[d.minor] = true
		}
		for _, a := range d.apps {
			children[a.ClassMinor] = d.minor
		}
		if d.appQoSOn {
			for tier := 1; tier <= 3; tier++ {
				child, _ := appQoSChildMinor(d.mid, tier)
				children[child] = d.minor
			}
		} else if len(d.apps) > 0 {
			children[v6AppLimitDefBase+uint16(d.mid)] = d.minor
		}
	}

	for i, idx := range ports.indexes {
		sent, err := v6CleanupOwnedHTBFn(tc.dir, ports.names[i], tc.fd, idx, false, down, children)
		p.report.NetlinkMessages += sent
		if err != nil {
			p.failAll(err)
			return nil
		}
	}
	if ports.ifb > 0 {
		sent, err := v6CleanupOwnedHTBFn(tc.dir, "ifb0", tc.fd, ports.ifb, true, up, nil)
		p.report.NetlinkMessages += sent
		if err != nil {
			p.failAll(err)
			return nil
		}
	}
	for _, name := range ports.names {
		for _, mid := range plan.inactiveUplink {
			if err := clearRestorePolice(tc.dir, name, mid); err != nil {
				p.failAll(fmt.Errorf("清理 %s/%d 残留 police: %w", name, mid, err))
			}
		}
		if p.firstErr != nil {
			return nil
		}
	}
	return children
}

type nativeRestoreClass struct {
	*nativeRestoreDevice
	mark, mask uint32
	needV6     bool
}

// 共享父类在设备不限速时沿用根速率，但突发量仍按用户的零目标计算。
func (tc *nativeRestoreHTB) rates(d *nativeRestoreDevice, idx int, up bool) (classRate, target uint64) {
	target = d.upBps
	if !up {
		target = scaledDownBps(d.dnBps, tc.scale[idx])
	}
	if target == 0 {
		return DefaultHTBRootRateBps, 0
	}
	return target, target
}

func (tc *nativeRestoreHTB) upsert(d nativeRestoreClass, idx int, up bool, ip string) (uint64, error) {
	rate, target := tc.rates(d.nativeRestoreDevice, idx, up)
	burst := tc.qos.burst(target)
	err := v6UpsertDeviceHTBWithDirFn(tc.dir, idx, d.minor, rate, rate, burst, burst, 0, d.mark, d.mask, ip, up)
	return rate, err
}

func (tc *nativeRestoreHTB) restoreDownstream(rep *V6NativeRestoreReport, d nativeRestoreClass, name string, idx int) error {
	rate, err := tc.upsert(d, idx, false, d.ipv4On(name))
	if err != nil {
		return fmt.Errorf("%s 下行: %w", name, err)
	}
	// 同一设备的应用限速和三档共用预算，必须在持锁的同一份
	// 父类读回上合并计划，不能先写满额应用再追加整份三档。
	var batch [][]byte
	if len(d.apps) > 0 {
		batch, err = buildAppLimitSubtreeNetlinkBatchWithAQM(idx, d.mid, rate, rate, d.mark, d.mask, d.apps, d.appQoSOn, tc.tick, tc.aqmMode)
		if err != nil {
			return err
		}
	}
	if d.appQoSOn {
		tiers, err := BuildAppQoSSubtreeNetlinkBatch(idx, d.mid, rate, rate, d.mark, d.mask, rep.QoSRatios, tc.tick)
		if err != nil {
			return err
		}
		batch = append(batch, tiers...)
	}
	if len(batch) == 0 {
		return nil
	}
	sent, err := restoreOwnedSubtree(tc.dir, name, tc.fd, idx, d.mid, d.needV6, batch, rep.QoSRatios)
	rep.NetlinkMessages += sent
	if err != nil {
		return err
	}
	if len(d.apps) > 0 {
		globalV6Subtrees.appLimitApplies.Add(1)
	}
	if d.appQoSOn {
		globalV6Subtrees.appQoSApplies.Add(1)
	}
	return nil
}

func (tc *nativeRestoreHTB) restoreDevices(p *nativeRestoreProgress, ports nativeRestorePorts, devices []nativeRestoreDevice, ipv6 map[string][]string) []nativePoliceFallback {
	var pending []nativePoliceFallback
	for i := range devices {
		d := nativeRestoreClass{nativeRestoreDevice: &devices[i], needV6: len(ipv6[devices[i].mac]) > 0}
		d.mark, d.mask = readDeviceMarkSpec(tc.dir, d.mid)
		for i, idx := range ports.indexes {
			p.failDevice(d.mac, tc.restoreDownstream(p.report, d, ports.names[i], idx))
		}
		if p.failed[d.mac] || !d.needsUplink() {
			continue
		}
		if ports.ifb > 0 {
			for _, idx := range ports.indexes {
				p.failDevice(d.mac, limitIFBReady(idx, ports.ifb, d.needV6))
			}
			if p.failed[d.mac] {
				continue
			}
			_, err := tc.upsert(d, ports.ifb, true, d.ipv4)
			p.failDevice(d.mac, err)
			if err == nil && d.upBps > 0 {
				for _, name := range ports.names {
					p.failDevice(d.mac, clearRestorePolice(tc.dir, name, d.mid))
				}
			}
		} else if d.upBps > 0 {
			for i, name := range ports.names {
				ip := d.ipv4On(name)
				err := applyNativeIngressPolice(tc.dir, name, d.mid, d.mac, ip, d.upBps, d.mark, d.mask)
				if err == nil {
					err = checkDevicePolice(tc.dir, name, d.mac, ip, d.mid, d.upBps)
				}
				if errors.Is(err, errLimitPolicePreflight) {
					if info, e := os.Stat(filepath.Join(tc.dir, "bin", "tc_manager.sh")); e == nil && info.Mode().IsRegular() {
						pending = append(pending, nativePoliceFallback{d.nativeRestoreDevice, name, ports.indexes[i]})
						continue
					}
				}
				p.failDevice(d.mac, err)
			}
		}
	}
	// 即使一口读回失败也继续核对其它口，保留每一份独立回执。
	for _, idx := range ports.indexes {
		tc.verify(p, devices, idx, false)
	}
	if ports.ifb > 0 {
		tc.verify(p, devices, ports.ifb, true)
	}
	return pending
}

// 每个接口只批量读回一次设备类。ACK 成功不能替代核对实际父级和 ceil。
func (tc *nativeRestoreHTB) verify(p *nativeRestoreProgress, devices []nativeRestoreDevice, idx int, up bool) {
	current, err := v6DumpHTBClassStatsOnSockFn(tc.fd, idx)
	if err != nil {
		p.failAll(err)
		return
	}
	if _, ok := current["1:1"]; !ok {
		p.failAll(errors.New("恢复后未找到 HTB 根类"))
		return
	}
	for i := range devices {
		d := &devices[i]
		id := fmt.Sprintf("1:%x", d.minor)
		stat, ok := current[id]
		if up && !d.needsUplink() {
			if ok {
				p.failDevice(d.mac, fmt.Errorf("上行类 %s 残留", id))
			}
			continue
		}
		rate, _ := tc.rates(d, idx, up)
		if !ok || stat.ParentRaw != rtnlHtbRootCls || !limitRateMatch(stat.CeilBps, rate) {
			p.failDevice(d.mac, fmt.Errorf("ifindex=%d %s 设备类速率或父级读回不一致", idx, id))
		}
	}
}

// 原生预检未写内核时才允许在释放 TC 锁后改走脚本。期间规则和接口都可能换代。
type nativePoliceFallback struct {
	*nativeRestoreDevice
	iface string
	idx   int
}

func (f nativePoliceFallback) apply(dir string, ifaces []string) error {
	dm, ok, err := rulesStore.GetDeviceMap(dir, f.mac)
	rate, re := mbpsStrToBytesPerSec(anyToRuleString(dm["up_mbps"]))
	if err != nil || !ok || re != nil || !anyToRuleBool(dm["limit_enabled"]) || rate != f.upBps ||
		anyToRuleInt(dm["mark_id"]) != f.mid || !limitRootLive(dir, f.iface, f.idx) {
		return errors.New("兼容路径启动前设备或接口已改变")
	}
	ip := f.ipv4On(f.iface)
	if ip != "" {
		// 解锁后旧租约可能换主，另一口的同址声明同样能否决本次下发。
		live, err := readLimitLiveDevicesForPorts(dir, ifaces, time.Now())
		if err != nil || live[f.mac].IP != ip || live[f.mac].Iface != f.ipv4Iface {
			return errors.New("兼容路径启动前设备地址归属已改变")
		}
	}
	kbit := max(uint64(64), f.upBps/125)
	rc, _ := runBin(dir, "tc_manager.sh", "set_uplink_police", f.iface, strconv.Itoa(f.mid), ip, strconv.FormatUint(kbit, 10)+"kbit", f.mac)
	if rc != 0 {
		return fmt.Errorf("set_uplink_police (%s): exit %d", f.iface, rc)
	}
	return checkDevicePolice(dir, f.iface, f.mac, ip, f.mid, f.upBps)
}
