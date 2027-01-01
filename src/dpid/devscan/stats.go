package devscan

import (
	"crypto/rand"
	"math"
	"time"
)

// FamilyStats 按 IPv4 收发、IPv6 收发排列，Retired 是已包含在 IPv6 中的退役地址结转。
type FamilyStats struct {
	Bytes   [4]int64
	Retired [2]int64
	// 原生采样按 /128 保留活动下行，不写入设备表。旧脚本只有分族合计。
	IPv6RX     map[string]int64
	Incomplete bool
}

// 同一方向可能只有部分规则复位。先扣掉仍在增长的旧计数，再扣掉
// 已转入当前退役表的字节，避免地址轮换时重复结转。
func (prev *FamilyStats) resetCarry(next *FamilyStats, i int) int64 {
	n := prev.Bytes[i]
	if i < 2 {
		if next.Bytes[i] >= n {
			return 0
		}
		return n
	}
	if i == 2 && prev.IPv6RX != nil && next.IPv6RX != nil {
		for addr, old := range prev.IPv6RX {
			if next.IPv6RX[addr] >= old {
				n -= min(n, old)
			}
		}
	} else if next.Bytes[i]-next.Retired[i-2] >= n-prev.Retired[i-2] {
		n = prev.Retired[i-2]
	}
	return max(0, n-next.Retired[i-2])
}

// AttachStats 每台设备独立核实。规则不全时只能复用同一设备、同一代地址的旧值，
// 不能把缺失的规则当作实测零，也不能丢掉其他设备的完整读数。
func (owners StatsOwners) AttachStats(parts map[string]FamilyStats, stats map[string][2]int64, prior StatsOwners, last map[string][2]int64) {
	for ip, owner := range owners {
		p, split := parts[ip]
		if _, ok := stats[ip]; ok && !p.Incomplete {
			if split {
				owner.families = &p
				owners[ip] = owner
			}
			continue
		}
		delete(stats, ip)
		old := prior[ip]
		if n, ok := last[ip]; ok && stats != nil && old.entry == owner.entry && old.epoch == owner.epoch {
			old.cached, old.sampledAt = true, 0
			owners[ip], stats[ip] = old, n
		}
	}
}

// NeedsSample 补装完成时，只有仍缺少同一归属的实测计数才需要立即读回。
func (owners StatsOwners) NeedsSample(prior StatsOwners, last map[string][2]int64) bool {
	for ip, owner := range owners {
		old := prior[ip]
		if _, ok := last[ip]; !ok || old.cached || old.entry != owner.entry || old.epoch != owner.epoch {
			return true
		}
	}
	return false
}

// MarkCached 标记复用的读数。五秒内重发保留原采样时间，读取失败传零时间，
// 旧累计仅供展示，直到再次成功读取。返回本次是否改变了输出字段。
func (owners StatsOwners) MarkCached(at time.Time) bool {
	changed := false
	for ip, owner := range owners {
		if owner.cached || !at.IsZero() && owner.sampledAt == at.UnixMilli() {
			continue
		}
		if at.IsZero() {
			owner.cached, owner.sampledAt = true, 0
		} else {
			owner.sampledAt = at.UnixMilli()
		}
		owners[ip], changed = owner, true
	}
	return changed
}

type bindingStats struct {
	epoch    uint64
	id       string
	previous FamilyStats
	carry    [4]int64
}

// 快照保留 C 兼容的原始合计，附加可选的同源差分凭据。避免嵌套对象，兼容旧脚本。
type observedDevice struct {
	Device
	Binding   string    `json:"stats_binding"`
	Cached    bool      `json:"stats_cached,omitempty"`
	SampledAt int64     `json:"stats_at_ms,omitempty"`
	Families  *[4]int64 `json:"stats_families,omitempty"`
	Carry     *[4]int64 `json:"stats_carry,omitempty"`
}

func (d *device) observation(c Device, owner statsOwner) observedDevice {
	s := &d.stats
	// 单独使用进程内序号会在离线淘汰、重启后撞上旧账的同一代次。
	if s.id == "" || s.epoch != d.bindingEpoch {
		*s = bindingStats{epoch: d.bindingEpoch, id: rand.Text()}
	}
	out := observedDevice{Device: c, Binding: s.id, Cached: owner.cached, SampledAt: owner.sampledAt}
	families := owner.families
	if families == nil {
		return out
	}
	// 两次计费之间可能多次复位，每次仅结转最后一次实测值。
	for i := range families.Bytes {
		lost := s.previous.resetCarry(families, i)
		s.carry[i] += min(math.MaxInt64-s.carry[i], lost)
	}
	s.previous = *families
	// 全零表示本次确认没有结转。缺字段只能代表旧格式或未读到分族计数。
	out.Families, out.Carry = &families.Bytes, &s.carry
	return out
}
