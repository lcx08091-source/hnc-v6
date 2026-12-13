// webui_access.go — v5.22 WebUI 访问白名单(Go 侧纵深防御 + 配置 + action)
//
// 配置: data/webui_access.json(本文件是唯一写者, 单行紧凑 JSON, 0600, tmp+rename)
//
//	{"mode":"all|allowlist|local_only","macs":["aa:bb:cc:dd:ee:ff","192.168.43.7","fd00::7"],"updated":<unix>}
//
//	all         (缺省, 文件不存在时) 任何热点/局域网客户端都能打开登录页(仍需配对)。
//	            防火墙层仍拒绝来自蜂窝上行口(rmnet*/ccmni*/…)的连接。
//	allowlist   只有列表里的 MAC / IP 与本机 loopback 能连上 8443/8080。
//	local_only  只有 127.0.0.1 / ::1(KSU WebUI 与本机浏览器)。
//
// 两层执行:
//  1. 防火墙(主): bin/webui_guard.sh 在 filter/INPUT 挂 HNC_WEBUI 链(v4+v6), 非放行
//     客户端收到 TCP RST(= connection refused), 连 TLS 握手都到不了。
//  2. 本文件(纵深): webuiAccessGuard 中间件按同一配置判定, 防火墙缺失/被清空/
//     iptables 不可用时仍挡在 HTTP 层(403 + Connection: close)。
//
// loopback 永远放行(两层都是), KSU WebUI 不可能被锁在外面。
// 文件损坏 / mode 非法 → 按 local_only 处理(fail-closed, 与 readAuthRequired 一致;
// 本机 KSU WebUI 仍可改回)。
//
// MAC → IP: 白名单条目可以是 MAC(随 DHCP 换 IP 也有效)。防火墙层直接用
// `-m mac --mac-source`; Go 层把请求源 IP 反查邻居表(v4 /proc/net/arp,
// v6 `ip -6 neigh`), 快照缓存 2 秒。

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/neigh"
)

const (
	webuiModeAll       = "all"
	webuiModeAllowlist = "allowlist"
	webuiModeLocalOnly = "local_only"
	webuiAccessMaxList = 32
	// webuiClientIPParam handleAction 为 webui_access_set 注入的请求源 IP(覆盖客户端同名参数)
	webuiClientIPParam = "_client_ip"
)

type webuiAccessCfg struct {
	Mode    string   `json:"mode"`
	Macs    []string `json:"macs"`
	Updated int64    `json:"updated,omitempty"`
}

func webuiAccessPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "webui_access.json")
}

// 32 个条目（含完整 IPv6 表示），给手写缩进和未来字段预留空间。
const webuiACLMaxBytes = 16 << 10

type webuiCfgCacheEntry struct {
	file os.FileInfo
	cfg  webuiAccessCfg
}

var (
	webuiCfgMu    sync.Mutex
	webuiCfgCache = map[string]webuiCfgCacheEntry{}
)

func loadWebUIAccess(dir string) webuiAccessCfg {
	cfg, err := readWebUIACL(dir, true)
	if err != nil {
		return webuiAccessCfg{Mode: webuiModeLocalOnly, Macs: []string{}}
	}
	return cfg
}

// 默认策略只适用于没有配置的目录。损坏、符号链接、未完成的迁移均不能放宽访问。
// 缓存匹配文件身份，避免同一时刻同长度的原子替换复用上一次允许名单。
func readWebUIACL(dir string, cached bool) (webuiAccessCfg, error) {
	if err := checkConfigWriteTarget(dir); err != nil {
		return webuiAccessCfg{}, err
	}
	p := webuiAccessPath(dir)
	st, err := os.Lstat(p)
	if err != nil {
		if cached && os.IsNotExist(err) {
			return webuiAccessCfg{Mode: webuiModeAll, Macs: []string{}}, nil
		}
		return webuiAccessCfg{}, err
	}
	same := func(other os.FileInfo) bool {
		return other != nil && st.Size() == other.Size() && st.ModTime().Equal(other.ModTime()) && os.SameFile(st, other)
	}
	if cached {
		webuiCfgMu.Lock()
		hit := webuiCfgCache[p]
		webuiCfgMu.Unlock()
		if same(hit.file) {
			return hit.cfg, nil
		}
	}
	raw, _, err := readRegularSnapshot(p, st, webuiACLMaxBytes)
	if err != nil {
		return webuiAccessCfg{}, err
	}
	cfg, err := decodeWebUIACL(raw)
	if err != nil {
		return webuiAccessCfg{}, err
	}
	if after, err := os.Lstat(p); err != nil || !same(after) {
		return webuiAccessCfg{}, errors.New("访问控制配置已换代")
	}
	webuiCfgMu.Lock()
	if len(webuiCfgCache) >= 64 {
		clear(webuiCfgCache)
	}
	webuiCfgCache[p] = webuiCfgCacheEntry{file: st, cfg: cfg}
	webuiCfgMu.Unlock()
	return cfg, nil
}

func decodeWebUIACL(raw []byte) (webuiAccessCfg, error) {
	var c webuiAccessCfg
	var fields map[string]json.RawMessage
	if len(raw) > webuiACLMaxBytes || !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &fields) != nil {
		return c, errors.New("访问控制配置格式错误")
	}
	// 与 WebUI guard 的根键和纯文本值保持一致。旧包的 allowed_macs
	// 从未授权访问，保留兼容读取但绝不把它升级为有效的 macs。
	if bytes.IndexByte(raw, '\\') >= 0 {
		return c, errors.New("访问控制字段不能使用转义")
	}
	for key, v := range fields {
		switch key {
		case "mode", "macs", "updated", "allowed_macs":
			if string(v) == "null" {
				return c, errors.New("访问控制字段不能为空")
			}
		default:
			return c, errors.New("访问控制字段不明确")
		}
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	switch c.Mode {
	case webuiModeAll, webuiModeAllowlist, webuiModeLocalOnly:
	default:
		return c, errors.New("无效的访问模式")
	}
	if c.Updated < 0 {
		return c, errors.New("更新时间无效")
	}
	if len(c.Macs) > webuiAccessMaxList {
		return c, errors.New("白名单超出长度限制")
	}
	for _, item := range c.Macs {
		normalized, bad := normalizeAllowEntries(item)
		if len(normalized) != 1 || bad != "" || strings.ContainsAny(item, ",; \n\t\r") {
			return c, errors.New("白名单条目格式错误")
		}
	}
	c.Macs, _ = normalizeAllowEntries(strings.Join(c.Macs, ","))
	return c, nil
}

func saveWebUIAccess(dir string, c webuiAccessCfg) error {
	release, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return err
	}
	defer release()
	if err = checkConfigWriteTarget(dir); err != nil {
		return err
	}
	p := webuiAccessPath(dir)
	if err = os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	if st, err := os.Lstat(p); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("访问控制目标不是常规文件")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if c.Macs == nil {
		c.Macs = []string{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err = decodeWebUIACL(b); err != nil {
		return err
	}
	if err = writeFileAtomicWithPerm(p, append(b, '\n'), 0600); err != nil {
		return err
	}
	return verifyWebUIACL(dir, c)
}

func webuiGuardConfirmed(cfg webuiAccessCfg, line string) bool {
	want := fmt.Sprintf("WEBUI_GUARD=applied mode=%s entries=%d v6=", cfg.Mode, len(cfg.Macs))
	return line == want+"0" || line == want+"1"
}

func verifyWebUIACL(dir string, want webuiAccessCfg) error {
	c, err := readWebUIACL(dir, false)
	if err != nil {
		return err
	}
	if c.Mode != want.Mode || c.Updated != want.Updated || !slices.Equal(c.Macs, want.Macs) {
		return errors.New("访问控制配置与提交结果不一致，请刷新")
	}
	return nil
}

// normalizeAllowEntries 解析逗号/空白分隔的 MAC / IP 列表: MAC 统一小写冒号格式,
// IP 用规范文本(IPv4-mapped 还原成 v4)。返回 (去重后的条目, 第一个非法条目)。
func normalizeAllowEntries(raw string) ([]string, string) {
	out := []string{}
	seen := map[string]bool{}
	f := func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }
	for _, tok := range strings.FieldsFunc(raw, f) {
		v := strings.ToLower(strings.TrimSpace(tok))
		if v == "" {
			continue
		}
		var norm string
		if m := strings.ReplaceAll(v, "-", ":"); macRE.MatchString(m) {
			if protectedSpecialMACs[m] {
				return out, tok
			}
			norm = m
		} else if ip := net.ParseIP(v); ip != nil && !strings.Contains(v, "%") {
			if ip.IsUnspecified() || ip.IsMulticast() {
				return out, tok
			}
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			norm = ip.String()
		} else {
			return out, tok
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, ""
}

// ── 客户端身份与邻居表(纯 Go Netlink + 单测桩兼容) ────────────

// clientIP 解析 RemoteAddr 为 net.IP(去端口、去 IPv6 zone、v4-mapped 还原)。
func clientIP(remoteAddr string) net.IP {
	host := ipOnly(remoteAddr)
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

// localAddrIP 从请求 Context(http.LocalAddrContextKey)提取连接到达的本地目标 IP。
func localAddrIP(r *http.Request) net.IP {
	if r == nil {
		return nil
	}
	la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || la == nil {
		return nil
	}
	return clientIP(la.String())
}

func isLoopbackIP(ip net.IP) bool { return ip != nil && ip.IsLoopback() }

// 邻居表来源:
//   - neighV6Dump 非 nil 时优先调用(单测 fixture 桩钩子);
//   - 生产默认 neighV6Dump == nil, 走纯 Go Netlink(neigh.Dump / DumpNativeIPv6Neighbors),
//     彻底消除每 2 秒 fork `ip -6 neigh show` 子进程。
var (
	neighArpPath  = "/proc/net/arp"
	neighV6Dump   func() (string, error)
	neighV6Native = defaultNativeNeigh6
	neighCacheTTL = 2 * time.Second
)

var (
	neighMu         sync.Mutex
	neighSnap       map[string]string // ip(规范文本) → mac
	neighSnapAt     time.Time
	neighSnapSrc    string // 快照对应的 arp 路径(测试切换 fixture 时失效)
	neighRefreshing bool
	neighWaitCh     chan struct{}
)

func defaultNativeNeigh6(into map[string]string) {
	if es, err := neigh.Dump(syscall.AF_INET6); err == nil {
		for _, e := range es {
			if !e.Usable() || e.IP == nil {
				continue
			}
			mac := strings.ToLower(e.MAC)
			if !macRE.MatchString(mac) {
				continue
			}
			into[e.IP.String()] = mac
		}
		return
	}
	if byMAC, err := DumpNativeIPv6Neighbors(nil); err == nil {
		for mac, ips := range byMAC {
			mac = strings.ToLower(strings.TrimSpace(mac))
			if !macRE.MatchString(mac) {
				continue
			}
			for _, ip := range ips {
				if ip != nil {
					into[ip.String()] = mac
				}
			}
		}
	}
}

func parseArpTable(r *bufio.Scanner, into map[string]string) {
	first := true
	for r.Scan() {
		if first { // 表头
			first = false
			continue
		}
		f := strings.Fields(r.Text())
		// IP address  HW type  Flags  HW address  Mask  Device
		if len(f) < 4 || f[2] == "0x0" {
			continue
		}
		mac := strings.ToLower(f[3])
		ip := net.ParseIP(f[0])
		if ip == nil || ip.To4() == nil || !macRE.MatchString(mac) || mac == "00:00:00:00:00:00" {
			continue
		}
		into[ip.To4().String()] = mac
	}
}

func parseNeigh6(out string, into map[string]string) {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		state := f[len(f)-1]
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		mac := ""
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "lladdr" {
				mac = strings.ToLower(f[i+1])
			}
		}
		ip := net.ParseIP(f[0])
		if ip == nil || !macRE.MatchString(mac) {
			continue
		}
		into[ip.String()] = mac
	}
}

// neighborMAC 返回 ip 当前对应的 MAC(查不到返回 "")。
// 缓存未命中时先释放 neighMu, 在锁外完成 /proc/net/arp 与 IPv6 邻居表查找后再加锁回填。
func neighborMAC(ip net.IP) string {
	if ip == nil {
		return ""
	}
	key := ip.String()
	for {
		neighMu.Lock()
		src := neighArpPath
		if neighSnap != nil && time.Since(neighSnapAt) <= neighCacheTTL && neighSnapSrc == src {
			mac := neighSnap[key]
			neighMu.Unlock()
			return mac
		}
		if neighRefreshing {
			wait := neighWaitCh
			neighMu.Unlock()
			<-wait
			continue
		}
		neighRefreshing = true
		wait := make(chan struct{})
		neighWaitCh = wait
		dumpFn := neighV6Dump
		nativeFn := neighV6Native
		neighMu.Unlock()

		var mac string
		func() {
			m := map[string]string{}
			defer func() {
				neighMu.Lock()
				neighSnap, neighSnapAt, neighSnapSrc = m, time.Now(), src
				neighRefreshing = false
				close(wait)
				mac = neighSnap[key]
				neighMu.Unlock()
			}()
			if f, err := os.Open(src); err == nil {
				parseArpTable(bufio.NewScanner(f), m)
				f.Close()
			}
			if dumpFn != nil {
				if out, err := dumpFn(); err == nil {
					parseNeigh6(out, m)
				}
			} else if nativeFn != nil {
				nativeFn(m)
			}
		}()
		return mac
	}
}

// webuiClientAllowed: ip 是否命中白名单条目(IP 直接比对; MAC 条目经邻居表反查)。
// 返回 (命中?, 反查到的 MAC —— 供错误信息用)。
func webuiClientAllowed(ip net.IP, entries []string) (bool, string) {
	if ip == nil {
		return false, ""
	}
	hasMAC := false
	for _, e := range entries {
		if strings.Contains(e, ":") && macRE.MatchString(e) {
			hasMAC = true
			continue
		}
		if eip := net.ParseIP(e); eip != nil && eip.Equal(ip) {
			return true, ""
		}
	}
	mac := neighborMAC(ip)
	if !hasMAC || mac == "" {
		return false, mac
	}
	for _, e := range entries {
		if e == mac {
			return true, mac
		}
	}
	return false, mac
}

// ── 上游公共 Wi-Fi / WAN 越权访问拦截(纵深防御) ───────────────

type webuiIfaceInfo struct {
	Name  string
	Up    bool
	Addrs []*net.IPNet
}

func defaultWebUIListIfaces() []webuiIfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]webuiIfaceInfo, 0, len(ifaces))
	for _, ifi := range ifaces {
		info := webuiIfaceInfo{Name: ifi.Name, Up: ifi.Flags&net.FlagUp != 0}
		if addrs, err := ifi.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn != nil && ipn.IP != nil {
					info.Addrs = append(info.Addrs, ipn)
				}
			}
		}
		out = append(out, info)
	}
	return out
}

// webuiListIfaces 系统网卡快照入口(单测可注入 fake 拓扑)。
var (
	webuiListIfaces   = defaultWebUIListIfaces
	webuiBoundaryTTL  = 2 * time.Second
	webuiBoundaryMu   sync.Mutex
	webuiBoundarySnap = map[string]webuiBoundaryEntry{}
)

type webuiBoundaryEntry struct {
	at           time.Time
	downSet      map[string]bool
	upSet        map[string]bool
	files        webuiBoundaryFiles
	sawState     bool
	sawEvidence  bool
	validUntil   time.Time
	ifaces       []webuiIfaceInfo
	downV4       []*net.IPNet
	downV6       []*net.IPNet
	explicitIdle bool
}

const webuiIfaceDetectMaxAge = 3 * time.Minute

// 文件身份变化使两秒的网卡缓存立即失效。先查直接父目录，不能让
// 符号链接、管道或已损坏的记录伪装成没有任何热点信息的首装状态。
type webuiBoundaryFiles [5]os.FileInfo

func webuiBoundarySources(hncDir string) (files webuiBoundaryFiles, ok bool) {
	run := filepath.Join(hncDir, "run")
	if err := backupDirCheck(run, false); err != nil {
		return files, os.IsNotExist(err)
	}
	for i, name := range []string{"hnc_state", "iface_detect.json", "hotspot_iface", "iface.cache", "wan_iface"} {
		st, err := os.Lstat(filepath.Join(run, name))
		if os.IsNotExist(err) {
			continue
		}
		limit := int64(128)
		if name == "iface_detect.json" {
			limit = 256 << 10
		}
		files[i] = st
		if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
			return files, false
		}
	}
	return files, true
}

func (f webuiBoundaryFiles) same(other webuiBoundaryFiles) bool {
	for i, file := range f {
		if !sameStatusFile(file, other[i]) {
			return false
		}
	}
	return true
}

func isExplicitIdleStateLine(upper string) bool {
	for _, kw := range []string{"IDLE", "PENDING", "INACTIVE", "OFF", "DOWN"} {
		if upper == kw || strings.HasPrefix(upper, kw+":") {
			return true
		}
	}
	return false
}

func readWebUIIfaceDetect(hncDir string, now time.Time) (liveRouteHints, bool) {
	return readRouteHints(hncDir, now, webuiIfaceDetectMaxAge)
}

func loadWebUIBoundary(hncDir string) webuiBoundaryEntry {
	files, safe := webuiBoundarySources(hncDir)
	now := time.Now()
	webuiBoundaryMu.Lock()
	prev, cached := webuiBoundarySnap[hncDir]
	webuiBoundaryMu.Unlock()
	if safe && cached && webuiBoundaryTTL > 0 && now.Sub(prev.at) <= webuiBoundaryTTL &&
		(prev.validUntil.IsZero() || now.Before(prev.validUntil)) && files.same(prev.files) {
		return prev
	}
	// 成功观察后状态消失时保持拒绝，等待状态恢复。干净首装仍使用原 ACL。
	sawState := prev.sawState || files[0] != nil
	sawEvidence := prev.sawEvidence || !safe || !files.same(webuiBoundaryFiles{})
	state := readLiveHotspotState(hncDir)
	explicitIdle := !safe || state.invalid || state.off != "" || sawState && state.iface == ""
	downSet, upSet := map[string]bool{}, map[string]bool{}
	var validUntil time.Time
	expire := func(at time.Time) {
		if deadline := at.Add(webuiIfaceDetectMaxAge); validUntil.IsZero() || deadline.Before(validUntil) {
			validUntil = deadline
		}
	}
	// 旧提示没有时间戳，只在主状态和新探测文件都未发布时补充热点名。
	readHint := func(name string, st os.FileInfo) string {
		if st == nil {
			return ""
		}
		if age := now.Sub(st.ModTime()); age < -time.Minute || age > webuiIfaceDetectMaxAge {
			return ""
		}
		b, _, err := readRegularSnapshot(filepath.Join(hncDir, "run", name), st, 128)
		v := strings.TrimSpace(string(b))
		if err != nil || !isValidHotspotIfaceName(v) {
			return ""
		}
		expire(st.ModTime())
		return v
	}

	det, detFresh := readWebUIIfaceDetect(hncDir, now)
	if detFresh {
		expire(det.observedAt)
	}
	upCandidates := []string{det.Upstream, det.TetherUpstream, det.LocalUpstream, readHint("wan_iface", files[4])}
	for _, up := range append(upCandidates, det.DefaultRouteIfaces...) {
		up = strings.TrimSpace(up)
		if isValidHotspotIfaceName(up) {
			upSet[up] = true
			upSet[strings.TrimPrefix(up, "v4-")] = true
		}
	}
	addDown := func(v string) {
		if !isValidHotspotIfaceName(v) || v == "lo" || isCellIface(v) || isVPNIface(v) || strings.HasPrefix(v, "clat") || strings.HasPrefix(v, "v4-") || upSet[v] {
			return
		}
		downSet[v] = true
	}
	if !explicitIdle {
		switch {
		case state.iface != "":
			// 当代 ACTIVE 只指明一个热点，不能把上一代缓存的副 STA 一并授权。
			addDown(state.iface)
		case detFresh && det.Method != "none":
			if det.Iface != "wlan0" || det.Wlan0AP {
				addDown(det.Iface)
			}
			if det.Wlan0AP && det.Iface == "" {
				addDown("wlan0")
			}
		case files[1] == nil:
			primary, cache := readHint("hotspot_iface", files[2]), readHint("iface.cache", files[3])
			if primary == "" {
				primary = cache
			}
			if primary != "wlan0" && (cache == "" || cache == primary) {
				addDown(primary)
			}
		}
		if detFresh && (state.iface == "" || det.Iface == "" || state.iface == det.Iface) {
			for _, usb := range det.USBTether {
				if hncUSBTetherRE.MatchString(usb) {
					addDown(usb)
				}
			}
			for _, bt := range det.BTTether {
				if hncBTTetherRE.MatchString(bt) {
					addDown(bt)
				}
			}
		}
	}
	ifaces := webuiListIfaces()
	var downV4, downV6 []*net.IPNet
	for _, ifi := range ifaces {
		if !ifi.Up || !downSet[ifi.Name] {
			continue
		}
		for _, ipn := range ifi.Addrs {
			if ipn == nil || ipn.IP == nil || ipn.IP.IsLoopback() || ipn.IP.IsUnspecified() || ipn.IP.IsMulticast() {
				continue
			}
			if v4 := ipn.IP.To4(); v4 != nil {
				downV4 = append(downV4, ipn)
			} else if !ipn.IP.IsLinkLocalUnicast() {
				downV6 = append(downV6, ipn)
			}
		}
	}

	e := webuiBoundaryEntry{
		at:           now,
		downSet:      downSet,
		upSet:        upSet,
		files:        files,
		sawState:     sawState,
		sawEvidence:  sawEvidence,
		validUntil:   validUntil,
		ifaces:       ifaces,
		downV4:       downV4,
		downV6:       downV6,
		explicitIdle: explicitIdle,
	}
	// 枚举网卡期间若正好切换代次，本次拒绝且不缓存混合结果。
	if after, ok := webuiBoundarySources(hncDir); !safe || !ok || !files.same(after) {
		e = webuiBoundaryEntry{explicitIdle: true, sawState: sawState || after[0] != nil, sawEvidence: true}
	}
	webuiBoundaryMu.Lock()
	// 另一读取者可能在枚举期间看到了有效或损坏的运行状态。
	latest := webuiBoundarySnap[hncDir]
	e.sawEvidence = e.sawEvidence || latest.sawEvidence
	e.sawState = e.sawState || latest.sawState
	if e.sawState && e.files[0] == nil {
		e.explicitIdle = true
	}
	if len(webuiBoundarySnap) > 16 {
		webuiBoundarySnap = map[string]webuiBoundaryEntry{}
	}
	webuiBoundarySnap[hncDir] = e
	webuiBoundaryMu.Unlock()
	return e
}

func isUpstreamWANIface(name string, b webuiBoundaryEntry) bool {
	if name == "" || b.downSet[name] {
		return false
	}
	if isCellIface(name) || isVPNIface(name) || strings.HasPrefix(name, "v4-") || strings.HasPrefix(name, "clat") {
		return true
	}
	if b.upSet[name] {
		return true
	}
	// 非热点下游集合内的 wlan0、有线 eth* 及副无线 wlan[1-9]* 一律按外部 WAN/STA 接口严防越权访问。
	if name == "wlan0" || strings.HasPrefix(name, "eth") || hncAPMaybeIfaceRE.MatchString(name) {
		return true
	}
	return false
}

// webuiRemoteBoundaryAllowed 纵深边界检查:
//  1. 若请求到达的本地目标 IP(http.LocalAddrContextKey)明确属于上游 WAN 接口(如公共 Wi-Fi wlan0/wlan1、eth0、rmnet*、tun*) → 拒绝;
//  2. 若 hnc_state 显式处于 IDLE/PENDING/OFF 等热点未激活状态(explicitIdle) → 拒绝一切非回环远程访问;
//  3. 若当前存在活跃热点下游子网, 而非回环客户端源 IP 不属于任何活跃热点下游子网 → 拒绝;
//  4. 无 hnc_state 且无活跃热点接口的空目录单测环境继续放行, 交由后续 mode/allowlist 判定。
func webuiRemoteBoundaryAllowed(hncDir string, client net.IP, dstLocal net.IP) bool {
	if client == nil {
		return false
	}
	b := loadWebUIBoundary(hncDir)

	if dstLocal != nil && !dstLocal.IsLoopback() && !dstLocal.IsUnspecified() {
		hitDown := false
		hitUp := false
		for _, ifi := range b.ifaces {
			if !ifi.Up {
				continue
			}
			owns := false
			for _, ipn := range ifi.Addrs {
				if ipn != nil && ipn.IP != nil && ipn.IP.Equal(dstLocal) {
					owns = true
					break
				}
			}
			if !owns {
				continue
			}
			if b.downSet[ifi.Name] {
				hitDown = true
			} else if isUpstreamWANIface(ifi.Name, b) {
				hitUp = true
			}
		}
		if hitUp || b.sawEvidence && !hitDown {
			return false
		}
	}

	if b.explicitIdle {
		return false
	}

	hasActiveDown := len(b.downV4) > 0 || len(b.downV6) > 0
	if !hasActiveDown {
		return !b.sawEvidence
	}

	if v4 := client.To4(); v4 != nil {
		for _, sub := range b.downV4 {
			if sub.Contains(v4) {
				return true
			}
		}
		return false
	}

	// IPv6 客户端: 链路本地(fe80::/10)没有跨路由器路由能力, 只要目标地址不在上游 WAN 口即允许进入后续白名单判定;
	// 全局/ULA 地址必须落在当前活跃热点下游 IPv6 子网内。
	if client.IsLinkLocalUnicast() {
		return true
	}
	for _, sub := range b.downV6 {
		if sub.Contains(client) {
			return true
		}
	}
	return false
}

// webuiAccessDecision 中间件与测试共用的判定(可选传入请求到达的本地目标 IP 做 WAN 边界校验)。
func webuiAccessDecision(hncDir string, ip net.IP, localIP ...net.IP) bool {
	if isLoopbackIP(ip) {
		return true
	}
	var dstIP net.IP
	if len(localIP) > 0 {
		dstIP = localIP[0]
	}
	if !webuiRemoteBoundaryAllowed(hncDir, ip, dstIP) {
		return false
	}
	cfg := loadWebUIAccess(hncDir)
	switch cfg.Mode {
	case webuiModeAll:
		return true
	case webuiModeAllowlist:
		ok, _ := webuiClientAllowed(ip, cfg.Macs)
		return ok
	default: // local_only / 未知
		return false
	}
}

var webuiDenyLogMu sync.Mutex
var webuiDenyLogAt = map[string]time.Time{}

// webuiAccessGuard 纵深防御中间件(在 authMiddleware 之前)。
func (s *server) webuiAccessGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r.RemoteAddr)
		dstIP := localAddrIP(r)
		if webuiAccessDecision(s.hncDir, ip, dstIP) {
			next.ServeHTTP(w, r)
			return
		}
		key := ipOnly(r.RemoteAddr)
		webuiDenyLogMu.Lock()
		if t, ok := webuiDenyLogAt[key]; !ok || time.Since(t) > time.Minute {
			if len(webuiDenyLogAt) > 256 {
				webuiDenyLogAt = map[string]time.Time{}
			}
			webuiDenyLogAt[key] = time.Now()
			log.Printf("webui_access: denied %s -> %v %s (mode=%s)", key, dstIP, r.URL.Path, loadWebUIAccess(s.hncDir).Mode)
		}
		webuiDenyLogMu.Unlock()
		w.Header().Set("Connection", "close")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "webui access denied for this client"})
	})
}

// ── /api/config 字段 ───────────────────────────────────────────

type webuiAccessView struct {
	ConfigValid bool     `json:"config_valid"`
	Mode        string   `json:"mode"`
	Macs        []string `json:"macs"`
	Port        int      `json:"port"`
	Firewall    string   `json:"firewall"` // run/webui_guard.state 首行(applied/failed 等), 没有则 ""
}

func webuiAccessForConfig(hncDir string) webuiAccessView {
	c, readErr := readWebUIACL(hncDir, true)
	if readErr != nil {
		c = webuiAccessCfg{Mode: webuiModeLocalOnly}
	}
	v := webuiAccessView{ConfigValid: readErr == nil, Mode: c.Mode, Macs: c.Macs, Port: 8443}
	if flagPort != nil && *flagPort > 0 {
		v.Port = *flagPort
	}
	if b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "webui_guard.state"), 4096); readErr == nil && err == nil {
		v.Firewall = strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	}
	if v.Macs == nil {
		v.Macs = []string{}
	}
	return v
}

// ── action: webui_access_set {mode, macs?} ────────────────────

func actionWebUIAccessSet(s *server, p map[string]string) actionResp {
	mode := strings.TrimSpace(p["mode"])
	switch mode {
	case webuiModeAll, webuiModeAllowlist, webuiModeLocalOnly:
	default:
		return actionResp{OK: false, Error: "bad params", Detail: "mode must be all|allowlist|local_only"}
	}
	cur := loadWebUIAccess(s.hncDir)
	entries := cur.Macs
	if raw, ok := p["macs"]; ok {
		list, bad := normalizeAllowEntries(raw)
		if bad != "" {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid MAC/IP entry: " + bad}
		}
		entries = list
	}
	if len(entries) > webuiAccessMaxList {
		return actionResp{OK: false, Error: "bad params", Detail: fmt.Sprintf("too many entries (max %d)", webuiAccessMaxList)}
	}
	// 自锁保护: 远程请求不能提交一个把自己挡在外面的配置(空白名单 = 只放行本机,
	// 只能在本机提交)。_client_ip 由 handleAction 从 RemoteAddr 注入, 不信任客户端。
	ip := clientIP(strings.TrimSpace(p[webuiClientIPParam]))
	if !isLoopbackIP(ip) {
		ipStr := "unknown"
		if ip != nil {
			ipStr = ip.String()
		}
		switch mode {
		case webuiModeLocalOnly:
			return actionResp{OK: false, Error: "self_lockout",
				Detail: "local_only would immediately lock out this remote client (ip " + ipStr + "); switch to local_only from the device itself (KSU WebUI)"}
		case webuiModeAllowlist:
			if ok, mac := webuiClientAllowed(ip, entries); !ok {
				who := "ip " + ipStr
				if mac != "" {
					who += ", mac " + mac
				}
				return actionResp{OK: false, Error: "self_lockout",
					Detail: "allowlist does not include the requesting client (" + who + "); add it to the list or apply from the device itself (KSU WebUI)"}
			}
		}
	}

	cfg := webuiAccessCfg{Mode: mode, Macs: entries, Updated: time.Now().Unix()}
	if err := saveWebUIAccess(s.hncDir, cfg); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	// 防火墙层; 失败不回滚(Go 层已按新配置生效), 但如实告知
	rc, out := runBin(s.hncDir, "webui_guard.sh", "apply")
	if err := verifyWebUIACL(s.hncDir, cfg); err != nil {
		return actionResp{Error: "access verification failed", Status: actionStatusFailed, Detail: err.Error(), Steps: map[string]string{"http": actionStepFailed, "firewall": actionStepUnknown}}
	}
	last := lastLine(out)
	steps := map[string]string{"http": actionStepVerified, "firewall": actionStepVerified}
	if rc != 0 || !webuiGuardConfirmed(cfg, last) {
		steps["firewall"] = actionStepFailed
		msg := "访问策略已保存，HTTP 层已核实，防火墙未能完整核实"
		if rc == 8 {
			steps["firewall"] = actionStepPartial
			msg = "访问策略已保存，HTTP 层已核实，防火墙仅部分生效"
		}
		return actionResp{OK: true, Status: actionStatusPartial, Detail: fmt.Sprintf("%s (rc=%d)", msg, rc), Steps: steps}
	}
	return actionResp{OK: true, Status: actionStatusVerified, Steps: steps, Detail: last}
}
