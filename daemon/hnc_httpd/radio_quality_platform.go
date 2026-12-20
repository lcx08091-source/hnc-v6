package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// 固定使用 Autorate 的第一个内置 IPv4 地址。禁止经由 DNS 解析或请求参数选点。
var qualityTarget = netip.MustParseAddrPort(defaultAutorateReflectors[0])
var errQualityBinding = errors.New("蜂窝接口无法绑定")

func radioUpstreamFresh(d ifaceDetect, now int64) bool {
	return d.Ts > 0 && d.Ts <= now && now-d.Ts <= 120
}

func qualityUpstream(d ifaceDetect, now int64) (string, bool) {
	up := strings.TrimPrefix(d.Upstream, "v4-")
	if !radioUpstreamFresh(d, now) || d.UpstreamClass != "cell" || !isCellIface(up) || d.VPNActive {
		return "", false
	}
	if d.LocalUpstream != "" && strings.TrimPrefix(d.LocalUpstream, "v4-") != up || d.LocalUpstreamClass != "" && d.LocalUpstreamClass != "cell" {
		return "", false
	}
	switch d.UpstreamSource {
	case "tethering":
		return up, strings.TrimPrefix(d.TetherUpstream, "v4-") == up
	case "route":
		return up, d.TetherUpstream == "" && d.LocalUpstream != ""
	}
	return "", false
}

// 只接受当前共享段的一条上游记录。仅有路由出口时，还需确定系统没有
// 另一条共享上游。物理口和同名 464XLAT 虚拟口属于同一条链路。
func qualityTetherMatch(raw string, card qualityCard) bool {
	if radioSnapshotFailed(raw) {
		return false
	}
	inState, wanted, found := false, false, false
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "Tether state:" {
			if inState {
				return false
			}
			inState = true
		}
		if strings.HasPrefix(line, "Log:") || strings.HasPrefix(line, "Hardware offload:") {
			break
		}
		if inState && strings.HasPrefix(line, "Upstream wanted:") {
			expected := "Upstream wanted: false"
			if card.tethered {
				expected = "Upstream wanted: true"
			}
			if wanted || found || line != expected {
				return false
			}
			wanted = true
		}
		value, ok := strings.CutPrefix(line, "Current upstream interface(s):")
		if !inState || !ok {
			continue
		}
		if !wanted || found {
			return false
		}
		found = true
		value = strings.TrimSpace(value)
		if !card.tethered {
			if value != "null" && value != "[]" {
				return false
			}
			continue
		}
		if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
			return false
		}
		physical, clat := false, false
		for part := range strings.SplitSeq(value[1:len(value)-1], ",") {
			name := strings.TrimSpace(part)
			switch {
			case name == card.physical && !physical:
				physical = true
			case name == "v4-"+card.physical && !clat:
				clat = true
			default:
				return false
			}
		}
		if !physical {
			return false
		}
	}
	return found
}

func qualityPhone(raw, up string, cached map[int]int) (int, int, bool) {
	p, _ := selectRadioPhone(raw, up, cached)
	// 同一次解析须同时核实活跃订阅、已连接槽位和当前数据口。
	if p == nil || !p.connected || !p.matched || !p.activeSub || !isCellIface(up) {
		return 0, 0, false
	}
	return p.slot, p.sub, true
}

func (s *server) qualityCard(ctx context.Context) (qualityCard, bool) {
	if runtime.GOOS != "android" || ctx.Err() != nil || s.simActive() || s.draining.Load() {
		return qualityCard{}, false
	}
	d := readIfaceDetect(s.hncDir)
	up, ok := qualityUpstream(d, time.Now().Unix())
	if !ok {
		return qualityCard{}, false
	}
	card := qualityCard{physical: up, tethered: d.UpstreamSource == "tethering"}
	raw, err := s.radioDump(ctx)
	if err != nil {
		return qualityCard{}, false
	}
	card.slot, card.sub, ok = qualityPhone(raw, up, sigCachedSlotSubIDs(s))
	if !ok {
		return qualityCard{}, false
	}
	tether, err := androidRadioCmd(ctx, "dumpsys", "tethering")
	return card, err == nil && qualityTetherMatch(tether, card)
}

func qualityRoute(raw, up string) (qualityLink, bool) {
	var l qualityLink
	line, tail, _ := strings.Cut(strings.TrimSpace(raw), "\n")
	// ip route get 的第二行可以是 cache 及其属性，不能忽略另一条路由或错误。
	tail = strings.TrimSpace(tail)
	if strings.ContainsRune(raw, 0) || strings.Contains(tail, "\n") ||
		tail != "" && tail != "cache" && !strings.HasPrefix(tail, "cache ") {
		return l, false
	}
	fields := strings.Fields(line)
	if !isCellIface(up) || len(fields) < 5 || fields[0] != qualityTarget.Addr().String() {
		return l, false
	}
	for i, field := range fields {
		if field != "dev" && field != "src" {
			continue
		}
		if i+1 >= len(fields) {
			return l, false
		}
		if field == "dev" {
			if l.device != "" {
				return l, false
			}
			l.device = fields[i+1]
			continue
		}
		src, err := netip.ParseAddr(fields[i+1])
		if l.source.IsValid() || err != nil || !src.Is4() || !src.IsGlobalUnicast() {
			return l, false
		}
		l.source = src
	}
	return l, l.source.IsValid() && (l.device == up || l.device == "v4-"+up)
}

func (s *server) qualityLink(ctx context.Context, card qualityCard) (qualityLink, bool) {
	if runtime.GOOS != "android" || ctx.Err() != nil || s.simActive() || s.draining.Load() {
		return qualityLink{}, false
	}
	d := readIfaceDetect(s.hncDir)
	up, ok := qualityUpstream(d, time.Now().Unix())
	if !ok || up != card.physical || (d.UpstreamSource == "tethering") != card.tethered {
		return qualityLink{}, false
	}
	// 每次建连前读内核实际路由。ip route get 不发送网络数据。
	raw, err := ExecIsolatedAndroidCmd(ctx, 200*time.Millisecond, "/system/bin/ip", "-4", "route", "get", qualityTarget.Addr().String())
	if err != nil {
		return qualityLink{}, false
	}
	link, ok := qualityRoute(string(raw), up)
	if !ok {
		return qualityLink{}, false
	}
	iface, err := net.InterfaceByName(link.device)
	if err != nil || iface.Index <= 0 || iface.Flags&net.FlagUp == 0 {
		return qualityLink{}, false
	}
	link.index = iface.Index
	return link, true
}

// 指定源地址并强制绑定设备。权限不足、接口消失或系统不支持时禁止回退。
func qualityTCP(ctx context.Context, link qualityLink) (time.Duration, error) {
	if runtime.GOOS != "android" || !link.source.Is4() || link.index <= 0 || !isCellIface(strings.TrimPrefix(link.device, "v4-")) {
		return 0, errQualityBinding
	}
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.IP(link.source.AsSlice())},
		Control: func(_, _ string, c syscall.RawConn) error {
			var bindErr error
			err := c.Control(func(fd uintptr) {
				bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, link.device)
			})
			if err != nil || bindErr != nil {
				return errQualityBinding
			}
			return nil
		},
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp4", qualityTarget.String())
	delta := time.Since(start)
	if err != nil {
		for _, cause := range []error{errQualityBinding, syscall.EPERM, syscall.EACCES, syscall.ENODEV, syscall.EADDRNOTAVAIL, syscall.ENETUNREACH, syscall.EAFNOSUPPORT} {
			if errors.Is(err, cause) {
				return 0, errQualityBinding
			}
		}
		return 0, err
	}
	_ = conn.Close()
	return delta, nil
}
