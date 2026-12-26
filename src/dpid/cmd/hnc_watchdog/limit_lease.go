package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
)

// 仅跟踪有设备限速的槽。离线后保留上次确认的地址，直到同口出现新的
// 唯一持有者。历史地址只用于判定是否需要重放，永不传给 tc。
type limitLease struct {
	mac, ip             string
	online, up, missing bool
}
type limitLeases map[uint32]limitLease

type limitScan struct {
	previous, current limitLeases
	rules, devices    os.FileInfo
	track, changed    bool
}

func (s *limitScan) fresh() bool {
	return wdTableCurrent(filepath.Join(natDataDir, "rules.json"), s.rules) &&
		wdTableCurrent(filepath.Join(natDataDir, "devices.json"), s.devices)
}

// 旧规则可省略开关，显式 null 或无法识别的值不能授权重放。
func leaseFlag(raw json.RawMessage, want bool) bool {
	if len(raw) == 0 {
		return true
	}
	var flag any
	return json.Unmarshal(raw, &flag) == nil && appQosFlagIs(flag, want)
}

func clientIPv4(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && a.As4()[0] > 0 && a.As4()[0] < 224
}

func (s *limitScan) observe(id uint32, mac, ip string, owners map[string]string, up bool) {
	prev := s.previous[id]
	if prev.mac != mac {
		prev = limitLease{}
	}
	next := limitLease{mac: mac, ip: prev.ip, up: up, missing: prev.missing && up}
	if ip != "" && owners[ip] == mac {
		next.ip, next.online = ip, true
		// 新设置的在线规则已由操作本身安装。看门狗重启首次接手时，
		// 不能假定曾在上次热点初始化的租约刷新中包含此设备。
		if s.previous == nil || prev.mac != "" && (!prev.online || prev.ip != ip) {
			s.changed = true
		}
	} else if owner := owners[prev.ip]; owner != "" && owner != mac {
		next.ip = ""
		s.changed = true
	}
	s.current[id] = next
}

// 复用三分钟一次的上行检查。只有已核验的 HNC IFB 路径才要求上行类，
// 缺失状态在恢复后重新布防，避免降级结果导致整表反复重放。
func (s *limitScan) checkIFB(index int, classes map[uint32]bool) {
	if len(s.current) == 0 {
		return
	}
	owner, err := readFileTrim(filepath.Join(natRunDir, "tc_ifb_root_ifb0"))
	if err != nil || owner != strconv.Itoa(index) {
		return
	}
	for id, lease := range s.current {
		if !lease.online || !lease.up {
			continue
		}
		missing := !classes[id]
		if missing && !lease.missing {
			s.changed = true
		}
		lease.missing = missing
		s.current[id] = lease
	}
}
