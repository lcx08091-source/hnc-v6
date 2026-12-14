package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/neigh"
)

// 只尝试删除同一热点上仍归属于原设备的过期动态邻居。
// 从上一次检测到执行期间，地址、接口和规则都可能已经换主。
type rmacNeighbor struct {
	evicted          bool
	mac, addr, iface string
	index            int
	seen             int64
}

type rmacCleanupState struct {
	observed map[string]rmacNeighbor
	cleared  map[rmacNeighbor]bool
	cursor   string
}

func rmacNeighborIP(raw any) string {
	text := strings.TrimSpace(asString(raw))
	if !rmacValidCleanIP(text) {
		return ""
	}
	return net.ParseIP(text).String()
}

// 多条记录声明同一地址时不猜测所有者。IPv6 的简写和全写是同一个地址。
func rmacIdleTargets(rows map[string]any, ap string, index int, before int64) map[string]rmacNeighbor {
	targets := make(map[string]rmacNeighbor)
	macs, ips := rmacClaims(rows)
	for key, row := range rows {
		d, _ := row.(map[string]any)
		mac := strings.ToLower(strings.TrimSpace(key))
		seen, _ := toInt64(d["last_seen"])
		for _, field := range []string{"ip", "ipv6"} {
			addr := rmacNeighborIP(d[field])
			if addr == "" || ips[addr] != 1 || macs[mac] != 1 {
				continue
			}
			if seen <= 0 || seen > before || !validMAC(mac) || !isRandomizedMAC(mac) || simulatedListingRow(mac, d) || d["iface"] != ap ||
				!strings.EqualFold(asString(d["mac"]), mac) || (d["online"] != nil && d["online"] != false) {
				continue
			}
			targets[addr] = rmacNeighbor{mac: mac, addr: addr, iface: ap, index: index, seen: seen}
		}
	}
	return targets
}

func (s *server) rmacCanRemove(n rmacNeighbor, now int64, age time.Duration) bool {
	if s.draining.Load() {
		return false
	}
	// 配置和设备表必须重新读。特别是旧行仍在，地址已经交给另一台设备的情形。
	rules, policy, policyErr, err := s.readRMACConfig()
	if policyErr != nil || (err != nil && !os.IsNotExist(err)) || time.Duration(policy.EphemeralGCMinutes)*time.Minute != age {
		return false
	}
	names, err := loadDeviceNames(filepath.Join(s.hncDir, deviceNamesRelPath))
	if err != nil || rmacBlacklistedMACSet(rules)[n.mac] || n.addr == ifaceIPv4(n.iface) {
		return false
	}
	for m := range names {
		if strings.EqualFold(strings.TrimSpace(m), n.mac) {
			return false
		}
	}
	devices, valid := rules["devices"].(map[string]any)
	if !valid && rules["devices"] != nil {
		return false
	}
	for m := range devices {
		if strings.EqualFold(strings.TrimSpace(m), n.mac) {
			return false
		}
	}
	return s.rmacStillUnclaimed(n, now, age)
}

var rmacDumpNeighbors = neigh.Dump
var rmacExecNeighDel = func(ctx context.Context, ip, iface string) error {
	path, ok := puLookupSysBin("ip")
	if !ok {
		return exec.ErrNotFound
	}
	return puPrepareExecCmd(exec.CommandContext(ctx, path, "neigh", "del", ip, "dev", iface)).Run()
}

func (s *server) rmacActiveInterface() (string, int) {
	ap, ok := hotspotRuntimeHint(s.hncDir, readLiveHotspotState(s.hncDir))
	if !ok || ap == "" || !isValidHotspotIfaceName(ap) || ap == "lo" || ap == "ifb0" || isCellIface(ap) || isVPNIface(ap) {
		return "", 0
	}
	index, err := neighIfaceIndexFn(ap)
	if err != nil || index <= 0 {
		return "", 0
	}
	return ap, index
}

func (s *server) rmacCleanupNeighbors(now int64, age time.Duration, rows map[string]any) {
	if s.draining.Load() {
		return
	}
	ap, index := s.rmacActiveInterface()
	if ap == "" || rows == nil || age < 5*time.Minute || age > 24*time.Hour {
		s.rmacGC = rmacCleanupState{}
		return
	}
	before := now - int64(age/time.Second)
	targets := rmacIdleTargets(rows, ap, index, before)
	s.rmacTrackRows(rows, targets, ap, index, now, before)
	if len(targets) == 0 {
		s.rmacGC.cleared = nil
		s.rmacGC.cursor = ""
		return
	}
	// 每轮只保留本实例上仍指向同一设备、地址、时间和接口代次的完成记录。
	var addrs []string
	done := make(map[rmacNeighbor]bool)
	for addr, n := range targets {
		if s.rmacGC.cleared[n] {
			done[n] = true
			continue
		}
		addrs = append(addrs, addr)
	}
	s.rmacGC.cleared = done
	if len(addrs) == 0 {
		s.rmacGC.cursor = ""
		return
	}
	sort.Strings(addrs)
	parent, finish := httpCommands.acquire()
	defer finish()
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	// 整批最多检查 16 个地址，子命令共用截止时间。轮转可避免故障地址始终排在前面。
	// 后续地址若只拿到剩余预算，下一轮让它先试一次。首项本身耗尽预算时
	// 仍跳过它继续轮转，避免长期卡住后面的地址。只保留位置，不沿用删除授权。
	var retryAfter string
	defer func() {
		if retryAfter != "" && ctx.Err() == context.DeadlineExceeded {
			s.rmacGC.cursor = retryAfter
		}
	}()
	start := sort.Search(len(addrs), func(i int) bool { return addrs[i] > s.rmacGC.cursor })
	for i := 0; i < min(len(addrs), 16); i++ {
		if ctx.Err() != nil || s.draining.Load() {
			return
		}
		addr := addrs[(start+i)%len(addrs)]
		if i > 0 {
			retryAfter = s.rmacGC.cursor
		}
		s.rmacGC.cursor = addr
		n := targets[addr]
		family := syscall.AF_INET
		if net.ParseIP(addr).To4() == nil {
			family = syscall.AF_INET6
		}
		exists, eligible, err := n.inspect(family, age)
		if err != nil || ctx.Err() != nil || s.draining.Load() {
			return
		}
		if !exists {
			done[n] = true
			continue
		}
		if !eligible || !s.rmacCanRemove(n, now, age) {
			continue
		}
		if name, id := s.rmacActiveInterface(); name != ap || id != index || ctx.Err() != nil || s.draining.Load() {
			return
		}
		// 上面读取多份配置期间，同一接口的地址仍可能换主。
		_, eligible, err = n.inspect(family, age)
		if err != nil || ctx.Err() != nil || s.draining.Load() {
			return
		}
		if !eligible {
			continue
		}
		if rmacExecNeighDel(ctx, addr, ap) != nil {
			continue
		}
		if s.draining.Load() || ctx.Err() != nil {
			return
		}
		exists, _, err = n.inspect(family, age)
		if err != nil || ctx.Err() != nil || s.draining.Load() {
			return
		}
		if !exists {
			done[n] = true
		}
	}
}

// 快照失败、目标缺席、归属不明和确认可回收是不同结果。
func (n rmacNeighbor) inspect(family int, age time.Duration) (exists, eligible bool, err error) {
	entries, err := rmacDumpNeighbors(family)
	if err != nil {
		return false, false, err
	}
	for _, e := range entries {
		if e.IfIndex != n.index || e.IP.String() != n.addr {
			continue
		}
		if exists {
			return true, false, nil
		}
		exists = true
		eligible = !e.Deleted && e.State == neigh.NUDStale && e.MAC == n.mac && e.HasCacheInfo && e.ConfirmedAgo >= age && e.UpdatedAgo >= age
	}
	return exists, eligible, nil
}
