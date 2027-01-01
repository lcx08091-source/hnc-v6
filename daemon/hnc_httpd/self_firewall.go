// self_firewall.go — HNC v6.x 本机应用防火墙 (HNC_SELF_UID) 与本机域名级 DNS 拦截引擎 (HNC_SELF_DNS)。
//
// 核心工程与防自锁安全保证:
//   1. 持久化落盘 data/self_firewall.json: 0600 临时文件 + fsync + rename 原子提交, 零 run/ tmpfs 膨胀。
//   2. 64 位原子字段严格置于结构体 offset 0, 100% 兼容 32 位 armeabi-v7a (GOARCH=arm)。
//   3. 六道防自锁安全红线:
//      (a) 硬性拒绝 appId = uid % 100000 < 10000 (系统/root/radio/netd/wifi 及多用户/双开系统守护进程永不可封);
//      (b) 硬性保护 Root 管理器、系统 WebView 与宿主包名 (含 /data/system/packages.list 多用户 + SDK 沙盒双向 UID 反查);
//      (c) HNC_SELF_UID 子链第 1 条铁定放行 -o lo (本机访问 127.0.0.1 或本机局域网 IP 均经 table local 走 lo 放行, 杜绝公网 8080/8443 穿透);
//      (d) IPv4/IPv6 双栈一律在锁外通过内存管道调用 iptables-restore / ip6tables-restore -w 2 --noflush
//          (携带 hubSanitizedAndroidEnv()), 无规则时清空子链并摘除 OUTPUT 跳转钩子实现待机零规则开销;
//      (e) Android 13+ SDK Sandbox 协同封禁: appId 在 10000..19999 (含多用户/双开) 自动同步为 userId*100000 + appId + 10000 生成同等规则;
//      (f) HNC_SELF_DNS 仅在 filter/OUTPUT 匹配 UDP/TCP :53 标签长度前缀 hex (--algo bm --icase) 执行 -j DROP,
//          严禁使用 REJECT 污染 netd DNS 评分, 严禁拦截 :853 DoT, 严禁触碰 mangle 表或 0x0000ffff fwmark。

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	selfFirewallUIDChain         = "HNC_SELF_UID"
	selfFirewallDNSChain         = "HNC_SELF_DNS"
	selfFirewallPerUserRange     = 100000
	selfFirewallMinAppUID        = 10000
	selfFirewallIsolatedMinAppID = 90000
	selfFirewallMaxAppUID        = 99999999
	selfFirewallSandboxMinUID    = 10000
	selfFirewallSandboxMaxUID    = 19999
	selfFirewallSandboxOffset    = 10000
	selfFirewallMaxUIDRules      = 512
	selfFirewallMaxDomains       = 1000
	selfFirewallMaxTargets       = 64
	selfFirewallRestoreTimeout   = 3 * time.Second

	SelfFirewallModeAllow          = "allow"
	SelfFirewallModeBlockCleartext = "block_cleartext"
	SelfFirewallModeBlockCellular  = "block_cellular"
	SelfFirewallModeBlockAll       = "block_all"

	defaultAndroidPackagesListPath = "/data/system/packages.list"
)

var selfFirewallCleartextPorts = []int{80, 8080, 8000, 8008, 8888}

const selfFirewallCleartextPortCSV = "80,8080,8000,8008,8888"

var selfFirewallCellularIfaces = []string{
	"rmnet+",
	"ccmni+",
	"seth_w+",
	"clat4+",
	"v4-+",
}

// selfFirewallCellularVPNIfaces 仅在全表默认路由中 VPN 活跃且物理默认路由仅有蜂窝口(无非 AP Wi-Fi/有线/USB)时动态追加。
var selfFirewallCellularVPNIfaces = []string{
	"tun+",
	"Meta",
	"wg+",
	"utun+",
	"sing_tun+",
}

// selfFirewallProtectedPackages 硬性受保护的 Root 管理器、WebView 与宿主包名列表（排序稳定输出）。
var selfFirewallProtectedPackages = []string{
	"com.agy",
	"com.android.webview",
	"com.google.android.webview",
	"com.rifsxd.ksunext",
	"com.sukisu.ultra",
	"com.topjohnwu.magisk",
	"io.github.vvb2060.magisk",
	"me.bmax.apatch",
	"me.weishu.kernelsu",
}

var selfFirewallProtectedPkgSet = func() map[string]bool {
	m := make(map[string]bool, len(selfFirewallProtectedPackages))
	for _, p := range selfFirewallProtectedPackages {
		m[p] = true
	}
	return m
}()

// SelfFirewallUIDRule 单应用 UID 本机防火墙规则。
type SelfFirewallUIDRule struct {
	UID           int      `json:"uid"`
	SDKSandboxUID int      `json:"sdk_sandbox_uid,omitempty"`
	Pkg           string   `json:"pkg,omitempty"`
	Packages      []string `json:"packages,omitempty"`
	SharedUID     bool     `json:"shared_uid,omitempty"`
	AppName       string   `json:"app_name,omitempty"`
	DisplayName   string   `json:"display_name,omitempty"`
	Mode          string   `json:"mode"` // "allow"(with non-empty block_targets) | "block_cleartext" | "block_cellular" | "block_all"
	BlockTargets  []string `json:"block_targets,omitempty"`
	UpdatedAt     int64    `json:"updated_at"`
}

type selfFirewallPersistDoc struct {
	Version        int                   `json:"version"`
	UpdatedAt      int64                 `json:"updated_at"`
	UIDRules       []SelfFirewallUIDRule `json:"uid_rules"`
	BlockedDomains []string              `json:"blocked_domains"`
	ReselectUIDs   []int                 `json:"reselect_uids,omitempty"`
}

type selfFirewallGuardError struct {
	Decision leakBlockGuardDecision
	Domain   string
}

func (e *selfFirewallGuardError) Error() string {
	if e == nil {
		return "domain blocked by shared infrastructure guard"
	}
	if e.Decision.Detail != "" {
		return e.Decision.Detail
	}
	return "domain blocked by guard: " + e.Domain
}

type selfFirewallValidationError struct {
	Code   string // "bad params" | "protected_uid" | "protected_package"
	Detail string
}

func (e *selfFirewallValidationError) Error() string {
	if e == nil {
		return "invalid self firewall parameter"
	}
	return e.Detail
}

type selfFirewallRestoreFunc func(isIPv6 bool, payload string) error
type selfFirewallIptFunc func(isIPv6 bool, args ...string) (string, error)

type selfFirewallEngine struct {
	// 64 位原子字段严格连续置于结构体顶部 offset 0, 8 (兼容 32 位 GOARCH=arm)
	applyCommits atomic.Uint64
	guardRejects atomic.Uint64

	syncDirty               atomic.Bool
	srv                     *server
	applyMu                 sync.Mutex
	mu                      sync.Mutex
	updatedAt               int64
	lastSyncErr             string
	diskSource              os.FileInfo
	diskDigest              string
	loadErr                 error
	lastSyncFailMono        int64
	uidRules                map[int]SelfFirewallUIDRule
	blockedDomains          map[string]bool
	packagesListPath        string
	packageSource           os.FileInfo
	reselectUIDs            []int
	bindingRepair           bool
	forceDataplane          bool
	cellularVPNHook         func() bool
	restoreExec             selfFirewallRestoreFunc
	iptExec                 selfFirewallIptFunc
	resolveBin              func(string) string
	lastAppliedCellVPN      bool
	lastAppliedCellVPNKnown bool
	lastRouteCheckMono      int64
	reconcileInFlight       atomic.Bool
}

var selfFirewallWriteSeq atomic.Uint64

// writeSelfFirewallAtomic0600 使用 0600 临时文件 + fsync + rename 原子落盘 data/self_firewall.json。
func writeSelfFirewallAtomic0600(path string, b []byte) (os.FileInfo, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := backupDirCheck(dir, false); err != nil {
		return nil, err
	}
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), selfFirewallWriteSeq.Add(1))
	if err := writeFreshSyncedFile(tmp, b, 0600); err != nil {
		return nil, err
	}
	st, err := statusFileInfo(tmp, selfFirewallFileMaxBytes)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return st, nil
}

func newSelfFirewallEngine(s *server) *selfFirewallEngine {
	eng := &selfFirewallEngine{
		srv:              s,
		uidRules:         make(map[int]SelfFirewallUIDRule),
		blockedDomains:   make(map[string]bool),
		packagesListPath: defaultAndroidPackagesListPath,
		resolveBin:       resolveScalpelBin,
	}
	eng.restoreExec = eng.defaultPipeRestore
	eng.iptExec = eng.defaultIptExec
	_, _ = eng.loadFromDisk()
	// 已落盘的空表同样有清理意图，允许启动脚本失败后自动补偿。
	if eng.diskSource != nil && s != nil && useNativeDataplane(s.hncDir) {
		eng.syncDirty.Store(true)
		_ = eng.syncDataplane()
	}
	return eng
}

func (e *selfFirewallEngine) persistPath() string {
	if e == nil || e.srv == nil || e.srv.hncDir == "" {
		return ""
	}
	return filepath.Join(e.srv.hncDir, "data", "self_firewall.json")
}

func splitSelfFirewallUID(uid int) (userID, appID int) {
	if uid < 0 {
		return -1, -1
	}
	return uid / selfFirewallPerUserRange, uid % selfFirewallPerUserRange
}

func isProtectedSelfFirewallSystemUID(uid int) bool {
	if uid < selfFirewallMinAppUID {
		return true
	}
	_, appID := splitSelfFirewallUID(uid)
	return appID < selfFirewallMinAppUID || appID >= selfFirewallIsolatedMinAppID
}

func stripSyntheticSelfFirewallPkg(raw string) string {
	p := strings.TrimSpace(raw)
	low := strings.ToLower(p)
	if strings.HasPrefix(low, "uid:") || strings.HasPrefix(low, "isolated:") {
		return ""
	}
	return p
}

func isPlaceholderSelfAppName(name, pkg string, uid int) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return true
	}
	if pkg != "" && strings.EqualFold(trimmed, pkg) {
		return true
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "uid:") || strings.HasPrefix(low, "uid ") || strings.HasPrefix(low, "isolated:") {
		return true
	}
	if uid > 0 && (low == fmt.Sprintf("本机应用 · uid %d", uid) || low == fmt.Sprintf("系统服务 (uid %d)", uid)) {
		return true
	}
	return false
}

func sdkSandboxUIDForApp(uid int) int {
	if uid < selfFirewallMinAppUID || uid > selfFirewallMaxAppUID {
		return 0
	}
	userID, appID := splitSelfFirewallUID(uid)
	if appID >= selfFirewallSandboxMinUID && appID <= selfFirewallSandboxMaxUID {
		sbUID := userID*selfFirewallPerUserRange + appID + selfFirewallSandboxOffset
		if sbUID <= selfFirewallMaxAppUID {
			return sbUID
		}
	}
	return 0
}

func isProtectedSelfFirewallPkg(pkg string) bool {
	p := strings.ToLower(strings.TrimSpace(pkg))
	if p == "" {
		return false
	}
	return selfFirewallProtectedPkgSet[p]
}

func sanitizeSelfFirewallText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if maxRunes <= 0 {
		maxRunes = 64
	}
	var b strings.Builder
	cnt := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		cnt++
		if cnt >= maxRunes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func isValidAndroidPkgName(pkg string) bool {
	return len(pkg) <= 160 && strings.Contains(pkg, ".") && validPackageToken(pkg)
}

// packages.list 也可能包含 android 等没有点号的系统包。
func validPackageToken(pkg string) bool {
	if len(pkg) == 0 {
		return false
	}
	if strings.HasPrefix(pkg, ".") || strings.HasSuffix(pkg, ".") || strings.Contains(pkg, "..") {
		return false
	}
	for i := 0; i < len(pkg); i++ {
		c := pkg[i]
		if c == '.' {
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

const selfFirewallFileMaxBytes = 16 << 20

var errSelfFirewallPackages = errors.New("无法核实 packages.list 的应用归属")

func (e *selfFirewallEngine) packages() (*appPackageCatalog, error) {
	var path string
	if e != nil {
		e.mu.Lock()
		path = e.packagesListPath
		e.mu.Unlock()
	}
	return readSelfFirewallPackages(path, e.srvHncDir())
}

// resolveLocalAppMetadata 尝试从本机缓存、packages.list 与 hostConnLookupPkgLabel 补齐 UID 对应的包名与显示名。
func (e *selfFirewallEngine) resolveLocalAppMetadata(uid int, hintPkg, hintAppName string) (pkg, appName string, allPkgs []string) {
	idx, _ := e.packages()
	return e.resolveAppMetadataFrom(uid, hintPkg, hintAppName, idx.byUID(uid))
}

func (e *selfFirewallEngine) resolveAppMetadataFrom(uid int, hintPkg, hintAppName string, sysPkgs []string) (pkg, appName string, allPkgs []string) {
	pkg = stripSyntheticSelfFirewallPkg(hintPkg)
	appName = sanitizeSelfFirewallText(hintAppName, 64)

	seen := make(map[string]bool, len(sysPkgs)+2)
	for _, sp := range sysPkgs {
		seen[sp] = true
		allPkgs = append(allPkgs, sp)
	}
	if pkg != "" && !seen[pkg] {
		seen[pkg] = true
		allPkgs = append(allPkgs, pkg)
	}

	var dpiName string
	hncDir := ""
	if e != nil && e.srv != nil {
		hncDir = e.srv.hncDir
	}
	if hncDir != "" {
		// 读取 run/dpi_state.json 中 self.apps_by_uid（含 display_name / app_name / label）补充包名与应用名
		if raw, err := readStatusFile(filepath.Join(hncDir, "run", "dpi_state.json"), (4<<20)-1); err == nil {
			var doc struct {
				Self *struct {
					AppsByUID map[string]struct {
						Pkg         string   `json:"pkg"`
						Pkgs        []string `json:"pkgs"`
						DisplayName string   `json:"display_name"`
						AppName     string   `json:"app_name"`
						Label       string   `json:"label"`
					} `json:"apps_by_uid"`
				} `json:"self"`
			}
			if json.Unmarshal(raw, &doc) == nil && doc.Self != nil {
				_, appID := splitSelfFirewallUID(uid)
				lookupKeys := []string{strconv.Itoa(uid)}
				if appID >= selfFirewallSandboxMinUID+selfFirewallSandboxOffset && appID <= selfFirewallSandboxMaxUID+selfFirewallSandboxOffset {
					lookupKeys = append(lookupKeys, strconv.Itoa(uid-selfFirewallSandboxOffset), strconv.Itoa(appID-selfFirewallSandboxOffset))
				} else if appID != uid && appID >= selfFirewallMinAppUID {
					lookupKeys = append(lookupKeys, strconv.Itoa(appID))
				}
				for _, k := range lookupKeys {
					if ap, ok := doc.Self.AppsByUID[k]; ok {
						if p := stripSyntheticSelfFirewallPkg(ap.Pkg); p != "" && !seen[p] {
							seen[p] = true
							allPkgs = append(allPkgs, p)
						}
						for _, p := range ap.Pkgs {
							lp := stripSyntheticSelfFirewallPkg(p)
							if lp != "" && !seen[lp] {
								seen[lp] = true
								allPkgs = append(allPkgs, lp)
							}
						}
						if dpiName == "" {
							for _, cand := range []string{ap.DisplayName, ap.AppName, ap.Label} {
								if clean := sanitizeSelfFirewallText(cand, 64); clean != "" {
									dpiName = clean
									break
								}
							}
						}
					}
				}
			}
		}
	}

	if pkg == "" && len(sysPkgs) > 0 {
		pkg = sysPkgs[0]
	}
	if pkg == "" && len(allPkgs) > 0 {
		pkg = allPkgs[0]
	}

	if isPlaceholderSelfAppName(appName, pkg, uid) {
		if dpiName != "" && !isPlaceholderSelfAppName(dpiName, pkg, uid) {
			appName = dpiName
		} else if e != nil && e.srv != nil && pkg != "" {
			if ix := e.srv.loadAPKIndex(); len(ix.labels) > 0 {
				if lb := sanitizeSelfFirewallText(ix.labels[pkg], 64); lb != "" {
					appName = lb
				}
			}
		}
		if isPlaceholderSelfAppName(appName, pkg, uid) && pkg != "" {
			if lb := sanitizeSelfFirewallText(hostConnLookupPkgLabel(hncDir, pkg), 64); lb != "" && !strings.EqualFold(lb, pkg) {
				appName = lb
			} else if appName == "" && lb != "" {
				appName = lb
			}
		}
		if appName == "" && dpiName != "" {
			appName = dpiName
		}
	}
	return pkg, appName, allPkgs
}

type parsedSelfBlockTarget struct {
	Canonical string
	IP        string
	Port      int
	IsIPv6    bool
}

func checkSelfBlockForbiddenHostOrGatewayIP(canonIP string) string {
	if canonIP == "" {
		return ""
	}
	for _, ifi := range webuiListIfaces() {
		for _, ipn := range ifi.Addrs {
			if ipn == nil || ipn.IP == nil || ipn.IP.IsUnspecified() || ipn.IP.IsMulticast() {
				continue
			}
			var own string
			if v4 := ipn.IP.To4(); v4 != nil {
				own = v4.String()
			} else {
				own = ipn.IP.String()
			}
			if own == canonIP {
				return "host own IP (" + canonIP + ") cannot be added to block_targets"
			}
		}
	}
	if gwIPs := parseDefaultGatewayIPsFromProcRoute(blProcNetRoutePath); gwIPs[canonIP] {
		return "default gateway IP (" + canonIP + ") cannot be added to block_targets"
	}
	return ""
}

// parseAndValidateSelfBlockTarget 严格校验单个远端公网 IP 或 ip:port / [ipv6]:port 目标。
// 严禁将私网/回环/CGNAT、198.18.0.0/15 Fake-IP、本机/网关 IP、:53/:853/WebUI 端口、公共 DNS 或共享 CDN IP 塞入 block_targets。
func parseAndValidateSelfBlockTarget(raw string) (parsedSelfBlockTarget, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return parsedSelfBlockTarget{}, errors.New("empty or oversized block_target")
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return parsedSelfBlockTarget{}, errors.New("block_target contains invalid characters")
		}
	}
	if strings.Contains(s, "/") {
		return parsedSelfBlockTarget{}, errors.New("CIDR prefix is not allowed in block_targets (single IP or ip:port only)")
	}

	hostStr := s
	portNum := 0
	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return parsedSelfBlockTarget{}, errors.New("invalid port in block_target")
			}
			hostStr = h
			portNum = n
		} else if strings.HasSuffix(s, "]") {
			hostStr = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		} else {
			return parsedSelfBlockTarget{}, errors.New("malformed bracketed IPv6 block_target")
		}
	} else if strings.Count(s, ":") == 1 {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return parsedSelfBlockTarget{}, errors.New("invalid ip:port block_target")
		}
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return parsedSelfBlockTarget{}, errors.New("port must be 1..65535 in block_target")
		}
		hostStr = h
		portNum = n
	}

	addr, err := netip.ParseAddr(hostStr)
	if err != nil || addr.Zone() != "" {
		return parsedSelfBlockTarget{}, errors.New("block_target must be a valid literal IP or ip:port")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return parsedSelfBlockTarget{}, errors.New("private, loopback, link-local, multicast, or unspecified IP cannot be blocked")
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) {
			return parsedSelfBlockTarget{}, errors.New("reserved or broadcast IPv4 cannot be blocked")
		}
		if b[0] == 100 && (b[1]&0xc0) == 64 {
			return parsedSelfBlockTarget{}, errors.New("CGNAT 100.64.0.0/10 IP cannot be added to block_targets")
		}
		if b[0] == 198 && (b[1]&0xfe) == 18 {
			return parsedSelfBlockTarget{}, errors.New("proxy Fake-IP 198.18.0.0/15 cannot be added to block_targets")
		}
	}
	if portNum == 53 || portNum == 853 {
		return parsedSelfBlockTarget{}, errors.New("DNS/DoT port 53/853 cannot be blocked in block_targets")
	}
	if portNum == 8443 || portNum == 8444 || portNum == 8080 {
		return parsedSelfBlockTarget{}, errors.New("WebUI management port cannot be blocked")
	}
	canonIP := addr.String()
	if _, isPublicDNS := hardBlockPublicDNSIPs[canonIP]; isPublicDNS {
		return parsedSelfBlockTarget{}, errors.New("public DNS resolver IP cannot be blocked")
	}
	if reason := checkSelfBlockForbiddenHostOrGatewayIP(canonIP); reason != "" {
		return parsedSelfBlockTarget{}, errors.New(reason)
	}
	if shared, vendor := detectSharedInfraIP(nil, canonIP); shared {
		return parsedSelfBlockTarget{}, fmt.Errorf("shared CDN/cloud IP (%s) cannot be added to block_targets", vendor)
	}

	isV6 := addr.Is6()
	canon := canonIP
	if portNum > 0 {
		if isV6 {
			canon = fmt.Sprintf("[%s]:%d", canonIP, portNum)
		} else {
			canon = fmt.Sprintf("%s:%d", canonIP, portNum)
		}
	}
	return parsedSelfBlockTarget{
		Canonical: canon,
		IP:        canonIP,
		Port:      portNum,
		IsIPv6:    isV6,
	}, nil
}

func normalizeSelfBlockTargetsList(rawTargets []string) ([]string, error) {
	return normalizeSelfBlockTargetsListForServer(nil, rawTargets)
}

func normalizeSelfBlockTargetsListForServer(s *server, rawTargets []string) ([]string, error) {
	if len(rawTargets) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(rawTargets))
	out := make([]string, 0, len(rawTargets))
	for _, raw := range rawTargets {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || unicode.IsSpace(r)
		}) {
			trimmed := strings.TrimSpace(tok)
			if trimmed == "" {
				continue
			}
			pt, err := parseAndValidateSelfBlockTarget(trimmed)
			if err != nil {
				return nil, err
			}
			if s != nil {
				if shared, vendor := detectSharedInfraIP(s, pt.IP); shared {
					return nil, fmt.Errorf("shared CDN/cloud IP (%s) cannot be added to block_targets", vendor)
				}
			}
			if !seen[pt.Canonical] {
				seen[pt.Canonical] = true
				out = append(out, pt.Canonical)
				if len(out) > selfFirewallMaxTargets {
					return nil, fmt.Errorf("too many block_targets (max %d)", selfFirewallMaxTargets)
				}
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func sanitizePersistedSelfBlockTargets(s *server, rawTargets []string) []string {
	if len(rawTargets) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(rawTargets))
	out := make([]string, 0, len(rawTargets))
	for _, raw := range rawTargets {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || unicode.IsSpace(r)
		}) {
			trimmed := strings.TrimSpace(tok)
			if trimmed == "" {
				continue
			}
			pt, err := parseAndValidateSelfBlockTarget(trimmed)
			if err != nil {
				continue
			}
			if s != nil {
				if shared, _ := detectSharedInfraIP(s, pt.IP); shared {
					continue
				}
			}
			if !seen[pt.Canonical] {
				seen[pt.Canonical] = true
				out = append(out, pt.Canonical)
				if len(out) >= selfFirewallMaxTargets {
					break
				}
			}
		}
		if len(out) >= selfFirewallMaxTargets {
			break
		}
	}
	sort.Strings(out)
	return out
}

// normalizeSelfDNSBlockDomain 严格规范化并校验本机 DNS 拦截域名（禁止通配符、禁止单标签 TLD、禁止纯 IP）。
func normalizeSelfDNSBlockDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.ToLower(s), "*.")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", errors.New("domain length must be 1..253 bytes")
	}
	if strings.ContainsAny(s, "* /\\:?#[]@!$&'()+,;=\"'\t\r\n") {
		return "", errors.New("domain contains forbidden characters or wildcards")
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", errors.New("HNC_SELF_DNS requires a domain name, not an IP literal")
	}
	if s == "localhost" || strings.HasSuffix(s, ".localhost") || strings.HasSuffix(s, ".local") {
		return "", errors.New("local hostname cannot be blocked in HNC_SELF_DNS")
	}
	if strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return "", errors.New("malformed domain labels")
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", errors.New("single-label TLD cannot be blocked")
	}
	allDigits := true
	for _, lab := range labels {
		if len(lab) < 1 || len(lab) > 63 {
			return "", errors.New("domain label length must be 1..63")
		}
		if lab[0] == '-' || lab[len(lab)-1] == '-' {
			return "", errors.New("domain label cannot start or end with '-'")
		}
		for i := 0; i < len(lab); i++ {
			c := lab[i]
			if c >= 'a' && c <= 'z' {
				allDigits = false
			} else if (c >= '0' && c <= '9') || c == '-' {
				if c == '-' {
					allDigits = false
				}
			} else {
				return "", errors.New("domain must contain only ASCII [a-z0-9.-]")
			}
		}
	}
	if allDigits {
		return "", errors.New("numeric IPv4 literal is not a valid domain")
	}
	return s, nil
}

// buildSelfDNSWireHex 编码与 HNC_CONNBLK_DNS 完全一致的 DNS QNAME 标签长度前缀 hex (如 "|03|ads|07|example|03|com|00|")。
func buildSelfDNSWireHex(domain string) (string, bool) {
	norm, err := normalizeSelfDNSBlockDomain(domain)
	if err != nil {
		return "", false
	}
	labels := strings.Split(norm, ".")
	var b strings.Builder
	for _, lab := range labels {
		if len(lab) < 1 || len(lab) > 63 {
			return "", false
		}
		fmt.Fprintf(&b, "|%02x|%s", len(lab), lab)
	}
	b.WriteString("|00|")
	return b.String(), true
}

func isValidSelfFirewallMode(mode string) bool {
	switch mode {
	case SelfFirewallModeAllow, SelfFirewallModeBlockCleartext, SelfFirewallModeBlockCellular, SelfFirewallModeBlockAll:
		return true
	default:
		return false
	}
}

// 旧版 blocked_domains 有对象数组与字符串数组两种形式。不能把
// 非法结构、重复字段或不含任何规则集合的残缺文件解释为清空指令。
func decodeSelfFirewallConfig(raw []byte) (selfFirewallPersistDoc, error) {
	var src struct {
		Version      int                   `json:"version"`
		UpdatedAt    int64                 `json:"updated_at"`
		UIDRules     []SelfFirewallUIDRule `json:"uid_rules"`
		Domains      json.RawMessage       `json:"blocked_domains"`
		ReselectUIDs []int                 `json:"reselect_uids"`
	}
	var doc selfFirewallPersistDoc
	if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &src) != nil || src.Version < 0 || src.Version > 1 {
		return doc, errors.New("本机防火墙配置格式无效")
	}
	doc.Version, doc.UpdatedAt, doc.UIDRules = src.Version, src.UpdatedAt, src.UIDRules
	doc.ReselectUIDs = src.ReselectUIDs
	if b := bytes.TrimSpace(src.Domains); len(b) > 0 && !bytes.Equal(b, []byte("null")) {
		if json.Unmarshal(b, &doc.BlockedDomains) != nil {
			var legacy []struct {
				Domain string `json:"domain"`
			}
			if err := json.Unmarshal(b, &legacy); err != nil {
				return doc, errors.New("invalid blocked_domains")
			}
			doc.BlockedDomains = make([]string, len(legacy))
			for i, row := range legacy {
				doc.BlockedDomains[i] = row.Domain
			}
		}
	}
	if doc.UIDRules == nil && doc.BlockedDomains == nil {
		return doc, errors.New("本机防火墙配置缺少规则集合")
	}
	if len(doc.UIDRules) > selfFirewallMaxUIDRules || len(doc.BlockedDomains) > selfFirewallMaxDomains || len(doc.ReselectUIDs) > selfFirewallMaxUIDRules {
		return doc, errors.New("本机防火墙规则数量超限")
	}
	seen := make(map[int]bool)
	for _, uid := range doc.ReselectUIDs {
		if uid < 1 || uid > selfFirewallMaxAppUID || seen[uid] {
			return doc, errors.New("invalid reselect_uids")
		}
		seen[uid] = true
	}
	for _, r := range doc.UIDRules {
		if r.Packages != nil {
			if len(r.Packages) == 0 || r.Pkg == "" {
				return doc, errors.New("invalid uid_rules packages")
			}
			slices.Sort(r.Packages)
			for i, pkg := range r.Packages {
				if !isValidAndroidPkgName(pkg) || i > 0 && pkg == r.Packages[i-1] {
					return doc, errors.New("invalid uid_rules packages")
				}
			}
		}
		if seen[r.UID] || r.UID <= 0 || r.UID > selfFirewallMaxAppUID || !isValidSelfFirewallMode(strings.ToLower(strings.TrimSpace(r.Mode))) || len(r.BlockTargets) > selfFirewallMaxTargets {
			return doc, errors.New("invalid or duplicate uid_rules")
		}
		seen[r.UID] = true
	}
	for _, d := range doc.BlockedDomains {
		if _, err := normalizeSelfDNSBlockDomain(d); err != nil {
			return doc, fmt.Errorf("invalid blocked_domains: %w", err)
		}
	}
	return doc, nil
}

func readSelfFirewallSource(path string) (os.FileInfo, []byte, error) {
	before, err := statusFileInfo(path, selfFirewallFileMaxBytes)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	raw, _, err := readRegularSnapshot(path, before, selfFirewallFileMaxBytes)
	if err != nil {
		return nil, nil, err
	}
	after, err := statusFileInfo(path, selfFirewallFileMaxBytes)
	if err != nil || !sameStatusFile(before, after) {
		return nil, nil, errors.New("本机防火墙配置在读取期间发生变化")
	}
	return before, raw, nil
}

func (e *selfFirewallEngine) loadFailedLocked(err error) error {
	e.loadErr = err
	e.lastSyncErr = err.Error()
	e.lastSyncFailMono = monoNowNs()
	e.syncDirty.Store(true)
	return err
}

// 构造或持 applyMu 时调用。在 e.mu 锁外完成读盘、解析和受保护包名校验。
// 失败沿用上次有效快照，禁止将未完成读取的空集合下发为拆链指令。
func (e *selfFirewallEngine) loadFromDisk() (bool, error) {
	p := e.persistPath()
	if p == "" {
		return false, nil
	}
	e.mu.Lock()
	prev := e.diskSource
	required := prev != nil || e.loadErr != nil || len(e.uidRules) > 0 || len(e.blockedDomains) > 0
	e.mu.Unlock()
	st, raw, err := readSelfFirewallSource(p)
	var doc selfFirewallPersistDoc
	var index *appPackageCatalog
	if err == nil {
		if st == nil {
			if !required {
				return false, nil
			}
			err = errors.New("本机防火墙配置已丢失，等待恢复")
		} else {
			doc, err = decodeSelfFirewallConfig(raw)
			if err == nil && len(doc.UIDRules) > 0 {
				index, err = e.packages()
			}
		}
	}
	uids := make(map[int]SelfFirewallUIDRule)
	domains := make(map[string]bool)
	if err == nil {
		for _, r := range doc.UIDRules {
			// 系统 UID、共享 UID 中已确认的核心应用仍按原有防自锁策略剔除。
			if isProtectedSelfFirewallSystemUID(r.UID) {
				continue
			}
			pkg := stripSyntheticSelfFirewallPkg(r.Pkg)
			r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
			r.BlockTargets = sanitizePersistedSelfBlockTargets(e.srv, r.BlockTargets)
			if r.Mode == SelfFirewallModeAllow && len(r.BlockTargets) == 0 {
				continue
			}
			r.Pkg = pkg
			r.AppName = sanitizeSelfFirewallText(r.AppName, 64)
			r.SDKSandboxUID = sdkSandboxUIDForApp(r.UID)
			uids[r.UID] = r
		}
		for _, d := range doc.BlockedDomains {
			nd, _ := normalizeSelfDNSBlockDomain(d)
			if dec := evaluateLeakBlockDomainGuard(e.srvHncDir(), nd); dec.Level != leakGuardLevelHardBlock {
				domains[nd] = true
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !sameStatusFile(prev, e.diskSource) {
		// 本进程已有更新的提交，不能让前一次重载覆盖它。
		return len(e.uidRules) > 0 || len(e.blockedDomains) > 0, e.loadErr
	}
	if err == nil {
		if current, statErr := statusFileInfo(p, selfFirewallFileMaxBytes); statErr != nil || !sameStatusFile(current, st) {
			err = errors.New("本机防火墙配置在重载期间发生变化")
		}
	}
	if err != nil {
		return false, e.loadFailedLocked(err)
	}
	e.diskSource, e.diskDigest = st, backupDigest(raw)
	e.loadErr = nil
	e.uidRules, e.blockedDomains, e.updatedAt = uids, domains, doc.UpdatedAt
	e.reselectUIDs = doc.ReselectUIDs
	e.bindingRepair = false
	e.bindUIDRulesLocked(index)
	return len(uids) > 0 || len(domains) > 0, nil
}

// 每次补偿与下发收尾都检查配置代次。旧命令结束不能抹掉并发写入
// 所记录的新错误，备份等待期间替换的旧 UID 也不能再次下发。
func (e *selfFirewallEngine) diskStatusLocked() error {
	if e.loadErr != nil {
		return e.loadErr
	}
	path := e.persistPath()
	if path == "" {
		return nil
	}
	st, err := statusFileInfo(path, selfFirewallFileMaxBytes)
	if err == nil && sameStatusFile(st, e.diskSource) || os.IsNotExist(err) && e.diskSource == nil {
		return nil
	}
	return errors.New("本机防火墙配置已变化，等待重新读取")
}

// GET 只刷新内存与待同步标志，不发防火墙命令，不抢占正在进行的重载或执行。
func (e *selfFirewallEngine) refreshDiskStatus() {
	if e == nil || !e.applyMu.TryLock() {
		return
	}
	defer e.applyMu.Unlock()
	e.mu.Lock()
	current := e.diskStatusLocked() == nil
	if current {
		e.refreshBindingsLocked()
	}
	e.mu.Unlock()
	if !current {
		if _, err := e.loadFromDisk(); err == nil {
			e.syncDirty.Store(true)
		}
	}
}

func (e *selfFirewallEngine) srvHncDir() string {
	if e != nil && e.srv != nil {
		return e.srv.hncDir
	}
	return ""
}

func (e *selfFirewallEngine) sortedSnapshotLocked() ([]SelfFirewallUIDRule, []string, int64) {
	rules := make([]SelfFirewallUIDRule, 0, len(e.uidRules))
	for _, r := range e.uidRules {
		cp := r
		cp.Packages = slices.Clone(r.Packages)
		if len(r.BlockTargets) > 0 {
			cp.BlockTargets = append([]string(nil), r.BlockTargets...)
		}
		cp.SDKSandboxUID = sdkSandboxUIDForApp(cp.UID)
		rules = append(rules, cp)
	}
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].UID < rules[j].UID
	})

	domains := make([]string, 0, len(e.blockedDomains))
	for d, active := range e.blockedDomains {
		if active && d != "" {
			domains = append(domains, d)
		}
	}
	sort.Strings(domains)
	return rules, domains, e.updatedAt
}

// 写锁顺序为 e.mu -> 跨进程 JSON 锁。备份只在释放所有文件锁后重载引擎。
// 外部已换代时不得用旧内存提交；包名索引丢失仍可撤销已知同一代规则。
func (e *selfFirewallEngine) saveLocked(now int64, withdraw bool) error {
	p := e.persistPath()
	if p == "" {
		return nil
	}
	if e.loadErr != nil && !(withdraw && e.diskSource != nil && errors.Is(e.loadErr, errSelfFirewallPackages)) {
		return e.loadErr
	}
	if now <= 0 {
		now = time.Now().Unix()
	}
	rules, domains, _ := e.sortedSnapshotLocked()
	doc := selfFirewallPersistDoc{Version: 1, UpdatedAt: now, UIDRules: rules, BlockedDomains: domains}
	for _, uid := range e.reselectUIDs {
		if _, active := e.uidRules[uid]; !active {
			doc.ReselectUIDs = append(doc.ReselectUIDs, uid)
		}
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	release, err := acquireConfigWriteLock(e.srvHncDir())
	if err != nil {
		return err
	}
	defer release()
	prev, raw, err := readSelfFirewallSource(p)
	if err != nil {
		return e.loadFailedLocked(err)
	}
	if !sameStatusFile(prev, e.diskSource) || prev != nil && backupDigest(raw) != e.diskDigest {
		return e.loadFailedLocked(errors.New("本机防火墙配置已变化，请重新读取后再操作"))
	}
	next, err := writeSelfFirewallAtomic0600(p, b)
	if err != nil {
		return err
	}
	e.diskSource, e.diskDigest, e.updatedAt = next, backupDigest(b), now
	e.reselectUIDs = doc.ReselectUIDs
	e.bindingRepair = false
	if len(e.uidRules) == 0 {
		e.loadErr = nil
	}
	e.syncDirty.Store(true)
	return nil
}

func (e *selfFirewallEngine) saveUIDLocked(uid int, next *SelfFirewallUIDRule, now int64, withdraw bool) error {
	prev, had := e.uidRules[uid]
	if next == nil {
		delete(e.uidRules, uid)
	} else {
		e.uidRules[uid] = *next
	}
	err := e.saveLocked(now, withdraw)
	if err != nil {
		if had {
			e.uidRules[uid] = prev
		} else {
			delete(e.uidRules, uid)
		}
	}
	return err
}

func (e *selfFirewallEngine) saveDomainLocked(name string, block bool, now int64) error {
	had := e.blockedDomains[name]
	if block {
		e.blockedDomains[name] = true
	} else {
		delete(e.blockedDomains, name)
	}
	err := e.saveLocked(now, !block)
	if err != nil {
		if had {
			e.blockedDomains[name] = true
		} else {
			delete(e.blockedDomains, name)
		}
	}
	return err
}

// ReloadFromDisk 与后台执行共用串行锁。首装从未发布配置时无拆链意图。
func (e *selfFirewallEngine) ReloadFromDisk() {
	if e == nil {
		return
	}
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	if _, err := e.loadFromDisk(); err != nil {
		return
	}
	e.mu.Lock()
	known := e.diskSource != nil
	e.mu.Unlock()
	if known {
		e.syncDirty.Store(true)
		_ = e.syncDataplaneLocked()
	}
}

// IsSyncDirty 返回数据面是否存在尚未成功同步至内核双栈链的脏状态。
func (e *selfFirewallEngine) IsSyncDirty() bool {
	if e == nil {
		return false
	}
	return e.syncDirty.Load()
}

// SyncIfDirty 当存在脏标记时执行一次内核双栈对账补偿同步。
func (e *selfFirewallEngine) SyncIfDirty() error {
	if e == nil || !e.syncDirty.Load() {
		return nil
	}
	return e.syncDataplane()
}

// SyncIfDirtyAfterCooldown 在存在脏标记且距上次失败已满 minCooldown 时执行后台补偿重试。
func (e *selfFirewallEngine) SyncIfDirtyAfterCooldown(minCooldown time.Duration) error {
	if e == nil || !e.syncDirty.Load() {
		return nil
	}
	if minCooldown > 0 {
		e.mu.Lock()
		lastFail := e.lastSyncFailMono
		e.mu.Unlock()
		if lastFail > 0 && monoNowNs()-lastFail < int64(minCooldown) {
			return nil
		}
	}
	return e.syncDataplane()
}

// ── 双栈 iptables-restore / ip6tables-restore 规则载荷纯函数构造器 ────────────

// evalCellularOnlyVPNFromRoutes 评估当前全表默认路由是否满足:
//  1. 存在活跃 VPN 默认路由接口 (tun*/Meta/wg*/utun*/sing_tun* 等);
//  2. 底层物理默认路由仅含蜂窝口 (rmnet*/ccmni*/seth_*/sipa_eth*/wwan*/clat4*);
//  3. 无任何非热点 AP 的 Wi-Fi / 有线 / USB 上游默认路由 (wlan*/eth*/usb*/rndis*/ncm*)。
//
// 仅在三者同时成立时返回 true, 彻底杜绝连 Wi-Fi 开 FlClash/VPN 时误断网!
func evalCellularOnlyVPNFromRoutes(defaultRouteDevs []string, activeIfaces map[string]bool, apIface string) bool {
	if len(defaultRouteDevs) == 0 {
		return false
	}
	apIface = strings.TrimSpace(apIface)
	hasVPN := false
	hasCellular := false
	hasNonAPWifiOrWired := false

	for _, rawDev := range defaultRouteDevs {
		dev := strings.TrimSpace(rawDev)
		if dev == "" || dev == "lo" {
			continue
		}
		if activeIfaces != nil && !activeIfaces[dev] {
			continue
		}
		if isVPNIface(dev) {
			hasVPN = true
			continue
		}
		phys := strings.TrimPrefix(dev, "v4-")
		phys = strings.TrimPrefix(phys, "clat4-")
		if (apIface != "" && (dev == apIface || phys == apIface)) || isAPIfaceName(dev) || isAPIfaceName(phys) {
			continue
		}
		switch {
		case isCellIface(phys) ||
			strings.HasPrefix(phys, "rmnet") ||
			strings.HasPrefix(phys, "ccmni") ||
			strings.HasPrefix(phys, "seth_") ||
			strings.HasPrefix(phys, "sipa_eth") ||
			strings.HasPrefix(phys, "wwan") ||
			strings.HasPrefix(dev, "clat4"):
			hasCellular = true
		case strings.HasPrefix(phys, "wlan") ||
			strings.HasPrefix(phys, "eth") ||
			strings.HasPrefix(phys, "usb") ||
			strings.HasPrefix(phys, "rndis") ||
			strings.HasPrefix(phys, "ncm") ||
			strings.HasPrefix(phys, "enx"):
			hasNonAPWifiOrWired = true
		}
	}
	return hasVPN && hasCellular && !hasNonAPWifiOrWired
}

func selfFirewallDetectActiveHotspotIface(hncDir string) string {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return ""
	}
	state := readLiveHotspotState(hncDir)
	if state.off != "" || state.invalid {
		return ""
	}
	if state.iface != "" {
		return state.iface
	}
	_, authIfc := v6ReadIfaceDetectDefaultWANs(hncDir)
	return authIfc
}

func selfFirewallIsCellularOnlyVPNActive(hncDir string) bool {
	ifs, err := v6LiveInterfacesFn()
	if err != nil || len(ifs) == 0 {
		return false
	}
	activeIfaces := make(map[string]bool, len(ifs))
	byIdx := make(map[int]string, len(ifs))
	seenDev := make(map[string]bool, 8)
	var defaultDevs []string
	addDev := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" && !seenDev[name] {
			seenDev[name] = true
			defaultDevs = append(defaultDevs, name)
		}
	}

	for _, ifi := range ifs {
		name := strings.TrimSpace(ifi.Name)
		if name == "" {
			continue
		}
		byIdx[ifi.Index] = name
		if (ifi.Flags & net.FlagUp) != 0 {
			activeIfaces[name] = true
			// Clash Meta / OpenVPN 常使用 0.0.0.0/1 + 128.0.0.0/1 (prefixLen=1) 劫持全局流量:
			// 只要 VPN 虚拟网卡处于 UP 且已配置单播地址, 即视为活跃 VPN 隧道候选。
			if isVPNIface(name) {
				if addrs, aerr := ifi.Addrs(); aerr == nil && len(addrs) > 0 {
					addDev(name)
				}
			}
		}
	}

	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		for idx, ln := range strings.Split(string(b), "\n") {
			if idx == 0 {
				continue
			}
			fs := strings.Fields(ln)
			if len(fs) >= 8 && fs[1] == "00000000" && fs[7] == "00000000" {
				if flags, ferr := strconv.ParseUint(fs[3], 16, 32); ferr == nil && (flags&0x1) != 0 {
					addDev(fs[0])
				}
			}
		}
	}
	if b6, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		for _, ln := range strings.Split(string(b6), "\n") {
			fs := strings.Fields(ln)
			// dest_net(0) dest_prefix(1) ... flags(8) dev(9)
			if len(fs) >= 10 && fs[0] == "00000000000000000000000000000000" && fs[1] == "00" {
				if flags, ferr := strconv.ParseUint(fs[8], 16, 32); ferr == nil && (flags&0x1) != 0 && (flags&0x00200000) == 0 {
					addDev(fs[9])
				}
			}
		}
	}
	if v6DumpDefaultRouteIfindexesFn != nil {
		if idxMap, nerr := v6DumpDefaultRouteIfindexesFn(); nerr == nil {
			for idx := range idxMap {
				if nm := byIdx[idx]; nm != "" {
					addDev(nm)
				}
			}
		}
	}
	if hncDir != "" {
		detWANs, _ := v6ReadIfaceDetectDefaultWANs(hncDir)
		for k := range detWANs {
			addDev(k)
		}
	}

	apIface := selfFirewallDetectActiveHotspotIface(hncDir)
	return evalCellularOnlyVPNFromRoutes(defaultDevs, activeIfaces, apIface)
}

func (e *selfFirewallEngine) shouldBlockCellularVPN() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	hook := e.cellularVPNHook
	forced := e.forceDataplane
	e.mu.Unlock()
	if hook != nil {
		return hook()
	}
	if forced {
		return false
	}
	return selfFirewallIsCellularOnlyVPNActive(e.srvHncDir())
}

// buildSelfUIDRestorePayloadWithOpts 生成 *filter 表 HNC_SELF_UID 子链的 --noflush 载荷。
// 当 rules 非空时, 链首第 1 条铁定且仅放行 -o lo (本机 127.0.0.1 及本机局域网 IP 均经内核 table local 走 lo, 严禁无目的 IP 豁免 8080/8443)。
func buildSelfUIDRestorePayloadWithOpts(isIPv6 bool, rules []SelfFirewallUIDRule, blockCellVPN bool) (payload string, ruleCount int) {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":" + selfFirewallUIDChain + " - [0:0]\n")
	if len(rules) == 0 {
		b.WriteString("COMMIT\n")
		return b.String(), 0
	}

	// 防自锁铁律第 3 道红线: 链首恒定放行 loopback, 严禁无地址限制放行 8443/8444/8080 导致公网明文/HTTPS 穿透
	fmt.Fprintf(&b, "-A %s -o lo -j RETURN\n", selfFirewallUIDChain)
	ruleCount++

	explicitUIDSet := make(map[int]bool, len(rules))
	for _, r := range rules {
		explicitUIDSet[r.UID] = true
	}

	var bodyBuf strings.Builder
	bodyRuleCnt := 0

	emitForUID := func(u int, r SelfFirewallUIDRule) {
		for _, rawTgt := range r.BlockTargets {
			pt, err := parseAndValidateSelfBlockTarget(rawTgt)
			if err != nil || pt.IsIPv6 != isIPv6 {
				continue
			}
			if pt.Port > 0 {
				fmt.Fprintf(&bodyBuf, "-A %s -d %s -p tcp --dport %d -m owner --uid-owner %d -j REJECT --reject-with tcp-reset\n",
					selfFirewallUIDChain, pt.IP, pt.Port, u)
				fmt.Fprintf(&bodyBuf, "-A %s -d %s -p udp --dport %d -m owner --uid-owner %d -j REJECT\n",
					selfFirewallUIDChain, pt.IP, pt.Port, u)
				bodyRuleCnt += 2
			} else {
				fmt.Fprintf(&bodyBuf, "-A %s -d %s -m owner --uid-owner %d -j REJECT\n",
					selfFirewallUIDChain, pt.IP, u)
				bodyRuleCnt++
			}
		}

		switch r.Mode {
		case SelfFirewallModeBlockCleartext:
			// 仅拦截明文 HTTP 端口 80,8080,8000,8008,8888, 100% 保留 :443 HTTPS 正常使用
			fmt.Fprintf(&bodyBuf, "-A %s -p tcp -m multiport --dports %s -m owner --uid-owner %d -j REJECT --reject-with tcp-reset\n",
				selfFirewallUIDChain, selfFirewallCleartextPortCSV, u)
			bodyRuleCnt++
		case SelfFirewallModeBlockCellular:
			for _, ifc := range selfFirewallCellularIfaces {
				fmt.Fprintf(&bodyBuf, "-A %s -o %s -m owner --uid-owner %d -j REJECT\n",
					selfFirewallUIDChain, ifc, u)
				bodyRuleCnt++
			}
			if blockCellVPN {
				for _, vIfc := range selfFirewallCellularVPNIfaces {
					fmt.Fprintf(&bodyBuf, "-A %s -o %s -m owner --uid-owner %d -j REJECT\n",
						selfFirewallUIDChain, vIfc, u)
					bodyRuleCnt++
				}
			}
		case SelfFirewallModeBlockAll:
			fmt.Fprintf(&bodyBuf, "-A %s -m owner --uid-owner %d -j REJECT\n",
				selfFirewallUIDChain, u)
			bodyRuleCnt++
		}
	}

	for _, r := range rules {
		if isProtectedSelfFirewallSystemUID(r.UID) || r.UID > selfFirewallMaxAppUID {
			continue
		}
		emitForUID(r.UID, r)
		// Android 13+ SDK Sandbox 协同封禁: appId 在 10000..19999 (含双开 userId*100000) 自动为 +10000 生成同等规则
		if sbUID := sdkSandboxUIDForApp(r.UID); sbUID > 0 && !explicitUIDSet[sbUID] {
			emitForUID(sbUID, r)
		}
	}

	b.WriteString(bodyBuf.String())
	ruleCount += bodyRuleCnt
	b.WriteString("COMMIT\n")
	return b.String(), ruleCount
}

// buildSelfDNSRestorePayload 生成 *filter 表 HNC_SELF_DNS 子链的 --noflush 载荷。
// 严格仅匹配 UDP/TCP :53 的标签长度前缀 hex (--algo bm --icase) 并执行 -j DROP, 零 REJECT, 零 :853 DoT, 零 mangle。
func buildSelfDNSRestorePayload(domains []string) (payload string, ruleCount int) {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":" + selfFirewallDNSChain + " - [0:0]\n")
	for _, dom := range domains {
		hexStr, ok := buildSelfDNSWireHex(dom)
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "-A %s -p udp --dport 53 -m string --algo bm --icase --hex-string \"%s\" -j DROP\n",
			selfFirewallDNSChain, hexStr)
		fmt.Fprintf(&b, "-A %s -p tcp --dport 53 -m string --algo bm --icase --hex-string \"%s\" -j DROP\n",
			selfFirewallDNSChain, hexStr)
		ruleCount += 2
	}
	b.WriteString("COMMIT\n")
	return b.String(), ruleCount
}

// ── 锁外双栈内存管道提交与空规则零开销拆链 ──────────────────────────────────

func (e *selfFirewallEngine) shouldRunDataplane() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	forced := e.forceDataplane
	e.mu.Unlock()
	if forced {
		return true
	}
	return e.srv != nil && useNativeDataplane(e.srv.hncDir)
}

func runPipeRestoreSanitizedOnce(binPath string, args []string, payload string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, binPath, args...))
	cmd.Env = hubSanitizedAndroidEnv()
	cmd.Stdin = strings.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%s timed out after %v: %w", filepath.Base(binPath), timeout, ctx.Err())
		}
		return fmt.Errorf("%s %v failed: %w (%s)", filepath.Base(binPath), args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e *selfFirewallEngine) defaultPipeRestore(isIPv6 bool, payload string) error {
	binName := "iptables-restore"
	if isIPv6 {
		binName = "ip6tables-restore"
	}
	resolver := e.resolveBin
	if resolver == nil {
		resolver = resolveScalpelBin
	}
	binPath := resolver(binName)
	if binPath == "" {
		if isIPv6 {
			return nil
		}
		return fmt.Errorf("%s not found", binName)
	}

	runWaitFallback := func(data string) error {
		err1 := runPipeRestoreSanitizedOnce(binPath, []string{"-w", "2", "--noflush"}, data, selfFirewallRestoreTimeout)
		if err1 == nil {
			return nil
		}
		if isXtablesWaitFlagError(err1.Error()) {
			err2 := runPipeRestoreSanitizedOnce(binPath, []string{"-w", "--noflush"}, data, selfFirewallRestoreTimeout)
			if err2 == nil {
				return nil
			}
			if isXtablesWaitFlagError(err2.Error()) {
				return runPipeRestoreSanitizedOnce(binPath, []string{"--noflush"}, data, selfFirewallRestoreTimeout)
			}
			return err2
		}
		return err1
	}

	err := runWaitFallback(payload)
	if err == nil {
		return nil
	}
	// HNC_SELF_UID 在裁剪 ipt_REJECT / ip6t_REJECT 模块的内核上安全降级为 -j DROP (HNC_SELF_DNS 原本即为 DROP)
	if strings.Contains(payload, "REJECT") && isIptablesRejectMissingError(err.Error()) {
		dropPayload := replaceRejectWithDropInRestorePayload(payload)
		if dropPayload != payload {
			if derr := runWaitFallback(dropPayload); derr == nil {
				return nil
			}
		}
	}
	return err
}

func (e *selfFirewallEngine) defaultIptExec(isIPv6 bool, args ...string) (string, error) {
	binName := "iptables"
	if isIPv6 {
		binName = "ip6tables"
	}
	resolver := e.resolveBin
	if resolver == nil {
		resolver = resolveScalpelBin
	}
	binPath := resolver(binName)
	if binPath == "" {
		return "", fmt.Errorf("%s not found", binName)
	}
	execOnce := func(fullArgs []string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := hardenCmd(exec.CommandContext(ctx, binPath, fullArgs...))
		cmd.Env = hubSanitizedAndroidEnv()
		var buf bytes.Buffer
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		err := cmd.Run()
		return buf.String(), err
	}
	out1, err1 := execOnce(append([]string{"-w", "2"}, args...))
	if err1 == nil {
		return out1, nil
	}
	if isXtablesWaitFlagError(out1 + " " + err1.Error()) {
		out2, err2 := execOnce(append([]string{"-w"}, args...))
		if err2 == nil {
			return out2, nil
		}
		if isXtablesWaitFlagError(out2 + " " + err2.Error()) {
			return execOnce(args)
		}
		return out2, err2
	}
	return out1, err1
}

func (e *selfFirewallEngine) ensureOutputHookOutsideLock(iptFn selfFirewallIptFunc, isIPv6 bool, chain string) error {
	if iptFn == nil {
		return nil
	}
	if _, err := iptFn(isIPv6, "-t", "filter", "-C", "OUTPUT", "-j", chain); err == nil {
		return nil
	}
	_, _ = iptFn(isIPv6, "-t", "filter", "-N", chain)
	out, err := iptFn(isIPv6, "-t", "filter", "-I", "OUTPUT", "1", "-j", chain)
	if err != nil {
		return fmt.Errorf("insert OUTPUT -> %s failed: %w (%s)", chain, err, strings.TrimSpace(out))
	}
	return nil
}

// 删除命令只有在明确告知规则或链不存在时才算已完成。锁忙、权限和超时
// 必须交回同步器重试，不能在挂钩仍可能存在时继续销毁链。
func selfFirewallAlreadyAbsent(op, text string) bool {
	m := strings.ToLower(text)
	return strings.Contains(m, "no chain/target/match") ||
		strings.Contains(m, "chain does not exist") ||
		strings.Contains(m, "chain_delete failed (no such file or directory)") ||
		op == "-D" && (strings.Contains(m, "bad rule (does a matching rule exist") ||
			strings.Contains(m, "rule_delete failed (no such file or directory)") ||
			strings.Contains(m, "already detached"))
}

func (e *selfFirewallEngine) detachAndRemoveChainOutsideLock(iptFn selfFirewallIptFunc, restoreFn selfFirewallRestoreFunc, isIPv6 bool, chain string) error {
	if iptFn == nil {
		if restoreFn != nil {
			return restoreFn(isIPv6, "*filter\n:"+chain+" - [0:0]\nCOMMIT\n")
		}
		return nil
	}
	for i := 0; i < 16; i++ {
		out, err := iptFn(isIPv6, "-t", "filter", "-D", "OUTPUT", "-j", chain)
		if err != nil {
			if selfFirewallAlreadyAbsent("-D", out+" "+err.Error()) {
				break
			}
			return fmt.Errorf("-D OUTPUT: %w (%s)", err, strings.TrimSpace(out))
		}
	}
	for _, op := range []string{"-F", "-X"} {
		out, err := iptFn(isIPv6, "-t", "filter", op, chain)
		if err != nil && !selfFirewallAlreadyAbsent(op, out+" "+err.Error()) {
			return fmt.Errorf("%s: %w (%s)", op, err, strings.TrimSpace(out))
		}
	}
	return nil
}

func isSelfDNSXtStringUnsupported(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "string") ||
		strings.Contains(msg, "xt_string") ||
		strings.Contains(msg, "ipt_string") ||
		strings.Contains(msg, "ip6t_string")
}

func isSelfFirewallIPv6Unsupported(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "ip6tables not found") || strings.Contains(msg, "ip6tables-restore not found") {
		return true
	}
	if strings.Contains(msg, "address family not supported") || strings.Contains(msg, "eafnosupport") {
		return true
	}
	if strings.Contains(msg, "table does not exist") ||
		strings.Contains(msg, "table 'filter' does not exist") ||
		strings.Contains(msg, "table `filter' does not exist") {
		return true
	}
	if (strings.Contains(msg, "ip6_tables") || strings.Contains(msg, "ip6table_filter")) && (strings.Contains(msg, "does not exist") || strings.Contains(msg, "no such file") || strings.Contains(msg, "not found")) {
		return true
	}
	return false
}

// syncDataplane 在锁外串行执行 IPv4 / IPv6 双栈内存管道原子提交与空规则拆链,
// 严格核验 HNC_SELF_UID 与 HNC_SELF_DNS 双栈挂载结果并维护 syncDirty 重试标志
// (保留裁剪内核缺 xt_string 或无 IPv6 filter 表的降级容错, 且绝不回滚已成功的 IPv4 规则)。
func (e *selfFirewallEngine) syncDataplane() error {
	if e == nil {
		return nil
	}
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	e.mu.Lock()
	needsReload := e.diskStatusLocked() != nil
	e.mu.Unlock()
	if needsReload {
		if _, err := e.loadFromDisk(); err != nil {
			return err
		}
	}
	return e.syncDataplaneLocked()
}

func (e *selfFirewallEngine) syncDataplaneLocked() error {
	enabled := e.shouldRunDataplane()
	e.mu.Lock()
	if err := e.diskStatusLocked(); err != nil {
		e.loadFailedLocked(err)
		e.mu.Unlock()
		return err
	}
	// 重试与切网也会重新生成整表，不能沿用上次选择时的 UID。
	if len(e.uidRules) > 0 {
		index, err := readSelfFirewallPackages(e.packagesListPath, e.srvHncDir())
		if err != nil {
			e.loadFailedLocked(err)
			e.mu.Unlock()
			return err
		}
		e.bindUIDRulesLocked(index)
	}
	var syncErr error
	if e.bindingRepair {
		// 持久化失配提示，防止旧 UID 再次分配后被磁盘旧规则重新启用。
		syncErr = e.saveLocked(time.Now().Unix(), true)
		if err := e.diskStatusLocked(); err != nil {
			e.loadFailedLocked(err)
			e.mu.Unlock()
			return err
		}
		if syncErr != nil && !enabled {
			e.loadFailedLocked(syncErr)
			e.mu.Unlock()
			return syncErr
		}
	}
	if !enabled {
		e.syncDirty.Store(false)
		e.lastSyncErr = ""
		e.lastSyncFailMono = 0
		e.mu.Unlock()
		return nil
	}
	source := e.diskSource
	rules, domains, _ := e.sortedSnapshotLocked()
	restoreFn := e.restoreExec
	iptFn := e.iptExec
	e.mu.Unlock()

	hasUID := len(rules) > 0
	hasDNS := len(domains) > 0
	hasCellularRule := false
	for _, r := range rules {
		if r.Mode == SelfFirewallModeBlockCellular {
			hasCellularRule = true
			break
		}
	}
	blockCellVPN := false
	if hasUID && hasCellularRule {
		blockCellVPN = e.shouldBlockCellularVPN()
	}

	recordErr := func(isV6 bool, stage string, err error) {
		if err == nil {
			return
		}
		if isV6 && isSelfFirewallIPv6Unsupported(err) {
			return
		}
		fam := "ipv4"
		if isV6 {
			fam = "ipv6"
		}
		wrapped := fmt.Errorf("%s %s: %w", fam, stage, err)
		if syncErr == nil {
			syncErr = wrapped
		} else {
			syncErr = fmt.Errorf("%v; %w", syncErr, wrapped)
		}
	}

	for _, isV6 := range []bool{false, true} {
		e.mu.Lock()
		changed := !sameStatusFile(source, e.diskSource) || e.packageSourceChangedLocked()
		e.mu.Unlock()
		if changed {
			recordErr(isV6, "HNC_SELF_UID", errors.New("配置或应用归属已更新，等待重新核对"))
			break
		}
		// 1) HNC_SELF_UID 子链同步或零开销拆链
		if hasUID {
			uidPayload, _ := buildSelfUIDRestorePayloadWithOpts(isV6, rules, blockCellVPN)
			var rerr error
			if restoreFn != nil {
				rerr = restoreFn(isV6, uidPayload)
			}
			if rerr != nil {
				recordErr(isV6, "restore HNC_SELF_UID", rerr)
			} else {
				herr := e.ensureOutputHookOutsideLock(iptFn, isV6, selfFirewallUIDChain)
				if herr != nil {
					recordErr(isV6, "hook HNC_SELF_UID", herr)
				}
			}
		} else {
			recordErr(isV6, "cleanup HNC_SELF_UID", e.detachAndRemoveChainOutsideLock(iptFn, restoreFn, isV6, selfFirewallUIDChain))
		}

		// 2) HNC_SELF_DNS 子链同步或零开销拆链（独立提交避免裁剪 xt_string 内核连坐回滚 HNC_SELF_UID）
		if hasDNS {
			dnsPayload, _ := buildSelfDNSRestorePayload(domains)
			var derr error
			if restoreFn != nil {
				derr = restoreFn(isV6, dnsPayload)
			}
			if derr == nil {
				herr := e.ensureOutputHookOutsideLock(iptFn, isV6, selfFirewallDNSChain)
				if herr != nil {
					recordErr(isV6, "hook HNC_SELF_DNS", herr)
				}
			} else if isSelfDNSXtStringUnsupported(derr) || (isV6 && isSelfFirewallIPv6Unsupported(derr)) {
				// 裁剪内核无 xt_string 或无 IPv6 filter 表时优雅降级保留配置并保护已成功的 UID/IPv4 链
				recordErr(isV6, "cleanup HNC_SELF_DNS", e.detachAndRemoveChainOutsideLock(iptFn, nil, isV6, selfFirewallDNSChain))
			} else {
				recordErr(isV6, "restore HNC_SELF_DNS", derr)
			}
		} else {
			recordErr(isV6, "cleanup HNC_SELF_DNS", e.detachAndRemoveChainOutsideLock(iptFn, restoreFn, isV6, selfFirewallDNSChain))
		}
	}

	e.mu.Lock()
	if err := e.diskStatusLocked(); err != nil {
		e.loadFailedLocked(err)
		e.mu.Unlock()
		return err
	}
	if !sameStatusFile(source, e.diskSource) || e.packageSourceChangedLocked() {
		syncErr = errors.New("本机防火墙配置或应用归属已更新，等待新一轮下发")
	}
	if syncErr != nil {
		e.syncDirty.Store(true)
		e.lastSyncErr = syncErr.Error()
		e.lastSyncFailMono = monoNowNs()
		e.mu.Unlock()
		return syncErr
	}
	e.syncDirty.Store(false)
	e.lastSyncErr = ""
	e.lastSyncFailMono = 0
	if hasUID && hasCellularRule {
		e.lastAppliedCellVPN = blockCellVPN
		e.lastAppliedCellVPNKnown = true
	} else {
		e.lastAppliedCellVPN = false
		e.lastAppliedCellVPNKnown = false
	}
	e.lastRouteCheckMono = monoNowNs()
	e.mu.Unlock()
	e.applyCommits.Add(1)
	return nil
}

// CheckNetworkFlipAndSync 当存在 block_cellular 规则且上游网络类型(Wi-Fi <-> 蜂窝)或 VPN 状态导致
// cellular-only VPN 拦截条件发生翻转时, 按需重同步双栈 HNC_SELF_UID 子链; 无翻转时零子进程开销。
func (e *selfFirewallEngine) CheckNetworkFlipAndSync() (bool, error) {
	if e == nil || !e.shouldRunDataplane() {
		return false, nil
	}
	e.mu.Lock()
	hasCellularRule := false
	for _, r := range e.uidRules {
		if r.Mode == SelfFirewallModeBlockCellular {
			hasCellularRule = true
			break
		}
	}
	prevVal := e.lastAppliedCellVPN
	prevKnown := e.lastAppliedCellVPNKnown
	e.mu.Unlock()
	if !hasCellularRule {
		return false, nil
	}
	curVal := e.shouldBlockCellularVPN()
	if prevKnown && curVal == prevVal {
		return false, nil
	}
	e.syncDirty.Store(true)
	err := e.syncDataplane()
	return err == nil, err
}

// ReconcileIfNeeded 执行 SyncIfDirty 冷却补偿与 block_cellular 切网/VPN 翻转按需重同步。
// 包表未换代且没有待同步项时，不为普通规则启动外部命令。
func (e *selfFirewallEngine) ReconcileIfNeeded(minDirtyCooldown time.Duration) (bool, error) {
	if e == nil || !e.shouldRunDataplane() {
		return false, nil
	}
	if !e.syncDirty.Load() && e.applyMu.TryLock() {
		e.mu.Lock()
		e.refreshBindingsLocked()
		e.mu.Unlock()
		e.applyMu.Unlock()
	}
	if e.syncDirty.Load() {
		err := e.SyncIfDirtyAfterCooldown(minDirtyCooldown)
		return err == nil && !e.syncDirty.Load(), err
	}
	e.mu.Lock()
	hasCellularRule := false
	for _, r := range e.uidRules {
		if r.Mode == SelfFirewallModeBlockCellular {
			hasCellularRule = true
			break
		}
	}
	lastCheck := e.lastRouteCheckMono
	e.mu.Unlock()
	if !hasCellularRule {
		return false, nil
	}
	act := activityNow()
	if act.Known && !act.ScreenOn && !act.WebUIActive {
		// 熄屏且无前台会话: 禁止高频空转轮询, 仅由显式切网对账入口(CheckNetworkFlipAndSync)按事件触发
		return false, nil
	}
	nowMono := monoNowNs()
	if lastCheck > 0 && nowMono > lastCheck && nowMono-lastCheck < int64(2*time.Second) {
		return false, nil
	}
	e.mu.Lock()
	e.lastRouteCheckMono = nowMono
	e.mu.Unlock()
	return e.CheckNetworkFlipAndSync()
}

func (e *selfFirewallEngine) triggerAsyncReconcile(minDirtyCooldown time.Duration) {
	if e == nil || !e.shouldRunDataplane() {
		return
	}
	e.mu.Lock()
	forced := e.forceDataplane
	checkPackages := !forced && !e.syncDirty.Load() && e.packageSourceChangedLocked()
	hasCell := false
	for _, r := range e.uidRules {
		if r.Mode == SelfFirewallModeBlockCellular {
			hasCell = true
			break
		}
	}
	e.mu.Unlock()
	// 单测显式开启 forceDataplane 时不派发后台异步协程防与断言竞态, 由同步 API / ReconcileIfNeeded 验证
	if forced || (!e.syncDirty.Load() && !hasCell && !checkPackages) {
		return
	}
	if !e.reconcileInFlight.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer e.reconcileInFlight.Store(false)
		_, _ = e.ReconcileIfNeeded(minDirtyCooldown)
	}()
}

// ── 核心读写操作与防自锁守卫校验 ────────────────────────────────────────────

func protectedUIDReasonDetail(uid int) string {
	_, appID := splitSelfFirewallUID(uid)
	if appID >= selfFirewallIsolatedMinAppID {
		return fmt.Sprintf("拒绝操作 UID %d：Android 隔离沙盒临时进程 (appId >= 90000) 无固定身份，不可持久封禁", uid)
	}
	return fmt.Sprintf("拒绝操作 UID %d：系统核心守护进程与特权服务 (appId < 10000) 永不可封禁", uid)
}

// SetUIDRule 设置或移除单个应用 UID 的防火墙规则:
//   - rawTargets == nil (未传 block_targets) 时自动继承该 UID 已有的 BlockTargets;
//   - mode == "allow" 且最终 block_targets 为空时调用 RemoveUIDRule 删除整条规则;
//   - mode == "allow" 且最终 block_targets 非空时保留单 UID 的 IP 封禁规则。
func (e *selfFirewallEngine) SetUIDRule(uid int, mode, rawPkg, rawAppName string, rawTargets []string, expected ...string) (*SelfFirewallUIDRule, bool, error) {
	if e == nil {
		return nil, false, errors.New("selfFirewall engine unavailable")
	}
	if uid > selfFirewallMaxAppUID {
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "uid out of valid Android range",
		}
	}
	if isProtectedSelfFirewallSystemUID(uid) {
		e.guardRejects.Add(1)
		return nil, false, &selfFirewallValidationError{
			Code:   "protected_uid",
			Detail: protectedUIDReasonDetail(uid),
		}
	}

	normMode := strings.ToLower(strings.TrimSpace(mode))
	if !isValidSelfFirewallMode(normMode) {
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "mode must be allow|block_cleartext|block_cellular|block_all",
		}
	}

	inPkg := stripSyntheticSelfFirewallPkg(rawPkg)
	if inPkg != "" && !isValidAndroidPkgName(inPkg) {
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "invalid Android package name",
		}
	}

	var normTargets []string
	if rawTargets == nil {
		e.mu.Lock()
		if prev, ok := e.uidRules[uid]; ok && len(prev.BlockTargets) > 0 {
			normTargets = append([]string(nil), prev.BlockTargets...)
			if inPkg == "" && prev.Pkg != "" {
				inPkg = stripSyntheticSelfFirewallPkg(prev.Pkg)
			}
			if strings.TrimSpace(rawAppName) == "" && prev.AppName != "" {
				rawAppName = prev.AppName
			}
		}
		e.mu.Unlock()
	} else if len(rawTargets) > 0 {
		parsed, err := normalizeSelfBlockTargetsListForServer(e.srv, rawTargets)
		if err != nil {
			return nil, false, &selfFirewallValidationError{
				Code:   "bad params",
				Detail: err.Error(),
			}
		}
		normTargets = parsed
	}

	pkg, members, ownerErr := e.confirmUIDSelection(uid, inPkg, expected, normMode == SelfFirewallModeAllow && len(normTargets) == 0)
	if ownerErr != nil {
		return nil, false, ownerErr
	}
	// mode == "allow" 且无任何单 IP 拦截目标时: 移除该 UID 的全部防火墙限制
	if normMode == SelfFirewallModeAllow && len(normTargets) == 0 {
		removed, err := e.RemoveUIDRule(uid)
		return nil, removed, err
	}

	resolvedPkg, resolvedAppName, allPkgs := e.resolveAppMetadataFrom(uid, pkg, rawAppName, members)
	for _, p := range allPkgs {
		if isProtectedSelfFirewallPkg(p) {
			e.guardRejects.Add(1)
			return nil, false, &selfFirewallValidationError{
				Code:   "protected_package",
				Detail: fmt.Sprintf("UID %d 归属受保护的核心应用 (%s)，已硬性拒绝封禁以防自锁", uid, p),
			}
		}
	}

	now := time.Now().Unix()
	rule := SelfFirewallUIDRule{
		UID:           uid,
		SDKSandboxUID: sdkSandboxUIDForApp(uid),
		Pkg:           resolvedPkg,
		Packages:      members,
		SharedUID:     len(members) > 1,
		AppName:       resolvedAppName,
		Mode:          normMode,
		BlockTargets:  normTargets,
		UpdatedAt:     now,
	}

	e.mu.Lock()
	if _, exists := e.uidRules[uid]; !exists && len(e.uidRules) >= selfFirewallMaxUIDRules {
		e.mu.Unlock()
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: fmt.Sprintf("uid_rules reached max capacity (%d)", selfFirewallMaxUIDRules),
		}
	}
	saveErr := e.saveUIDLocked(uid, &rule, now, false)
	e.mu.Unlock()
	if saveErr != nil {
		return nil, false, saveErr
	}

	e.syncDirty.Store(true)
	dpErr := e.syncDataplane()
	e.notifyLeakGuardChanged()
	if dpErr != nil {
		return &rule, true, fmt.Errorf("%w: %w", errSelfFirewallCommitted, dpErr)
	}
	if !e.sameActiveOwner(rule) {
		return nil, false, changedSelfOwner(uid)
	}
	return &rule, true, nil
}

// AddUIDBlockTarget 为指定应用 UID 追加单个远端公网 IP/ip:port 封禁目标（保留该 UID 原有 Mode, 无规则时以 mode="allow" 承载）。
func (e *selfFirewallEngine) AddUIDBlockTarget(uid int, rawTarget, rawPkg, rawAppName string, expected ...string) (*SelfFirewallUIDRule, bool, error) {
	if e == nil {
		return nil, false, errors.New("selfFirewall engine unavailable")
	}
	if uid > selfFirewallMaxAppUID {
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "uid out of valid Android range",
		}
	}
	if isProtectedSelfFirewallSystemUID(uid) {
		e.guardRejects.Add(1)
		return nil, false, &selfFirewallValidationError{
			Code:   "protected_uid",
			Detail: protectedUIDReasonDetail(uid),
		}
	}
	inPkg := stripSyntheticSelfFirewallPkg(rawPkg)
	if inPkg != "" && !isValidAndroidPkgName(inPkg) {
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "invalid Android package name",
		}
	}
	if isProtectedSelfFirewallPkg(inPkg) {
		e.guardRejects.Add(1)
		return nil, false, &selfFirewallValidationError{
			Code:   "protected_package",
			Detail: fmt.Sprintf("禁止封禁受保护的核心管理器/WebView/宿主应用 (%s)", inPkg),
		}
	}

	normOne, err := normalizeSelfBlockTargetsListForServer(e.srv, []string{rawTarget})
	if err != nil || len(normOne) == 0 {
		detail := "invalid block_target"
		if err != nil {
			detail = err.Error()
		}
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: detail,
		}
	}
	canonTgt := normOne[0]

	pkg, members, ownerErr := e.confirmUIDSelection(uid, inPkg, expected, false)
	if ownerErr != nil {
		return nil, false, ownerErr
	}
	resolvedPkg, resolvedAppName, allPkgs := e.resolveAppMetadataFrom(uid, pkg, rawAppName, members)
	for _, p := range allPkgs {
		if isProtectedSelfFirewallPkg(p) {
			e.guardRejects.Add(1)
			return nil, false, &selfFirewallValidationError{
				Code:   "protected_package",
				Detail: fmt.Sprintf("UID %d 归属受保护的核心应用 (%s)，已硬性拒绝封禁以防自锁", uid, p),
			}
		}
	}

	now := time.Now().Unix()
	e.mu.Lock()
	cur, exists := e.uidRules[uid]
	if !exists && len(e.uidRules) >= selfFirewallMaxUIDRules {
		e.mu.Unlock()
		return nil, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: fmt.Sprintf("uid_rules reached max capacity (%d)", selfFirewallMaxUIDRules),
		}
	}
	mode := cur.Mode
	if mode == "" || !isValidSelfFirewallMode(mode) {
		mode = SelfFirewallModeAllow
	}
	merged := make([]string, 0, len(cur.BlockTargets)+1)
	already := false
	for _, t := range cur.BlockTargets {
		if t == canonTgt {
			already = true
		}
		merged = append(merged, t)
	}
	if !already {
		if len(merged) >= selfFirewallMaxTargets {
			e.mu.Unlock()
			return nil, false, &selfFirewallValidationError{
				Code:   "bad params",
				Detail: fmt.Sprintf("too many block_targets (max %d)", selfFirewallMaxTargets),
			}
		}
		merged = append(merged, canonTgt)
		sort.Strings(merged)
	}
	if resolvedPkg == "" {
		resolvedPkg = cur.Pkg
	}
	if resolvedAppName == "" {
		resolvedAppName = cur.AppName
	}
	nextRule := SelfFirewallUIDRule{
		UID:           uid,
		SDKSandboxUID: sdkSandboxUIDForApp(uid),
		Pkg:           resolvedPkg,
		Packages:      members,
		SharedUID:     len(members) > 1,
		AppName:       resolvedAppName,
		Mode:          mode,
		BlockTargets:  merged,
		UpdatedAt:     now,
	}
	saveErr := e.saveUIDLocked(uid, &nextRule, now, false)
	e.mu.Unlock()
	if saveErr != nil {
		return nil, false, saveErr
	}

	e.syncDirty.Store(true)
	dpErr := e.syncDataplane()
	e.notifyLeakGuardChanged()
	if dpErr != nil {
		return &nextRule, !already, fmt.Errorf("%w: %w", errSelfFirewallCommitted, dpErr)
	}
	if !e.sameActiveOwner(nextRule) {
		return nil, false, changedSelfOwner(uid)
	}
	return &nextRule, !already, nil
}

// RemoveUIDBlockTarget 从指定应用 UID 的防火墙规则中移除单个 IP/ip:port 目标;
// 若该 UID 的 Mode 为 "allow" 且移除后无剩余目标, 自动删除整条 UID 规则并在空表时拆链。
func (e *selfFirewallEngine) RemoveUIDBlockTarget(uid int, rawTarget string) (bool, error) {
	if e == nil {
		return false, errors.New("selfFirewall engine unavailable")
	}
	if uid > selfFirewallMaxAppUID {
		return false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "uid out of valid Android range",
		}
	}
	if isProtectedSelfFirewallSystemUID(uid) {
		return false, &selfFirewallValidationError{
			Code:   "protected_uid",
			Detail: protectedUIDReasonDetail(uid),
		}
	}
	canonTgt := strings.TrimSpace(rawTarget)
	if pt, err := parseAndValidateSelfBlockTarget(canonTgt); err == nil {
		canonTgt = pt.Canonical
	}
	if canonTgt == "" {
		return false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "empty block_target",
		}
	}

	now := time.Now().Unix()
	e.mu.Lock()
	cur, exists := e.uidRules[uid]
	if !exists || len(cur.BlockTargets) == 0 {
		e.mu.Unlock()
		return false, e.SyncIfDirty()
	}
	var kept []string
	removed := false
	for _, t := range cur.BlockTargets {
		if strings.EqualFold(t, canonTgt) {
			removed = true
			continue
		}
		kept = append(kept, t)
	}
	if !removed {
		e.mu.Unlock()
		return false, e.SyncIfDirty()
	}
	var next *SelfFirewallUIDRule
	if !(cur.Mode == "" || cur.Mode == SelfFirewallModeAllow) || len(kept) > 0 {
		cur.BlockTargets = kept
		cur.UpdatedAt = now
		next = &cur
	}
	saveErr := e.saveUIDLocked(uid, next, now, true)
	e.mu.Unlock()
	if saveErr != nil {
		return false, saveErr
	}

	e.syncDirty.Store(true)
	dpErr := e.syncDataplane()
	e.notifyLeakGuardChanged()
	if dpErr != nil {
		return true, fmt.Errorf("%w: %w", errSelfFirewallCommitted, dpErr)
	}
	return true, nil
}

// RemoveUIDRule 移除指定应用 UID 的本机防火墙规则。
func (e *selfFirewallEngine) RemoveUIDRule(uid int) (bool, error) {
	if e == nil {
		return false, errors.New("selfFirewall engine unavailable")
	}
	if uid > selfFirewallMaxAppUID {
		return false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "uid out of valid Android range",
		}
	}
	if isProtectedSelfFirewallSystemUID(uid) {
		return false, &selfFirewallValidationError{
			Code:   "protected_uid",
			Detail: protectedUIDReasonDetail(uid),
		}
	}
	now := time.Now().Unix()
	e.mu.Lock()
	_, existed := e.uidRules[uid]
	var saveErr error
	if existed {
		saveErr = e.saveUIDLocked(uid, nil, now, true)
	}
	e.mu.Unlock()
	if saveErr != nil {
		return false, saveErr
	}
	if existed {
		e.syncDirty.Store(true)
	}
	dpErr := e.syncDataplane()
	if existed {
		e.notifyLeakGuardChanged()
	}
	if dpErr != nil {
		if !existed {
			return false, dpErr
		}
		return existed, fmt.Errorf("%w: %w", errSelfFirewallCommitted, dpErr)
	}
	return existed, nil
}

// ClearAll 清空本机应用防火墙规则（scope: ""|"all"|"uid"|"dns"）并在全空时摘除 OUTPUT 钩子。
func (e *selfFirewallEngine) ClearAll(scope string) (removedUIDs, removedDomains int, err error) {
	if e == nil {
		return 0, 0, errors.New("selfFirewall engine unavailable")
	}
	sc := strings.ToLower(strings.TrimSpace(scope))
	if sc == "" {
		sc = "all"
	}
	if sc != "all" && sc != "uid" && sc != "dns" {
		return 0, 0, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: "scope must be all|uid|dns",
		}
	}
	now := time.Now().Unix()
	e.mu.Lock()
	oldUIDs, oldDomains := e.uidRules, e.blockedDomains
	oldReselect := e.reselectUIDs
	if sc == "all" || sc == "uid" {
		removedUIDs = len(e.uidRules)
		e.reselectUIDs = nil
		e.uidRules = make(map[int]SelfFirewallUIDRule)
	}
	if sc == "all" || sc == "dns" {
		removedDomains = len(e.blockedDomains)
		e.blockedDomains = make(map[string]bool)
	}
	saveErr := e.saveLocked(now, true)
	if saveErr != nil {
		e.uidRules, e.blockedDomains = oldUIDs, oldDomains
		e.reselectUIDs = oldReselect
	}
	e.mu.Unlock()
	if saveErr != nil {
		return 0, 0, saveErr
	}
	e.syncDirty.Store(true)
	dpErr := e.syncDataplane()
	e.notifyLeakGuardChanged()
	if dpErr != nil {
		return removedUIDs, removedDomains, fmt.Errorf("%w: %w", errSelfFirewallCommitted, dpErr)
	}
	return removedUIDs, removedDomains, nil
}

// BlockDomain 添加本机 DNS 拦截域名（前置复用三级共享 CDN/公共基础设施守卫）。
func (e *selfFirewallEngine) BlockDomain(rawDomain string, force bool) (normDomain string, guardDec leakBlockGuardDecision, added bool, err error) {
	if e == nil {
		return "", leakBlockGuardDecision{}, false, errors.New("selfFirewall engine unavailable")
	}
	nd, nerr := normalizeSelfDNSBlockDomain(rawDomain)
	if nerr != nil {
		return "", leakBlockGuardDecision{}, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: nerr.Error(),
		}
	}

	guardDec = evaluateLeakBlockDomainGuard(e.srvHncDir(), nd)
	if guardDec.Level == leakGuardLevelHardBlock {
		e.guardRejects.Add(1)
		return nd, guardDec, false, &selfFirewallGuardError{Decision: guardDec, Domain: nd}
	}
	if guardDec.Level == leakGuardLevelWarnConfirm && !force {
		e.guardRejects.Add(1)
		return nd, guardDec, false, &selfFirewallGuardError{Decision: guardDec, Domain: nd}
	}

	now := time.Now().Unix()
	e.mu.Lock()
	already := e.blockedDomains[nd]
	if !already && len(e.blockedDomains) >= selfFirewallMaxDomains {
		e.mu.Unlock()
		return nd, guardDec, false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: fmt.Sprintf("blocked_domains reached max capacity (%d)", selfFirewallMaxDomains),
		}
	}
	saveErr := e.saveDomainLocked(nd, true, now)
	e.mu.Unlock()
	if saveErr != nil {
		return nd, guardDec, false, saveErr
	}
	e.syncDirty.Store(true)
	dpErr := e.syncDataplane()
	e.notifyLeakGuardChanged()
	if dpErr != nil {
		return nd, guardDec, !already, fmt.Errorf("%w: %w", errSelfFirewallCommitted, dpErr)
	}
	return nd, guardDec, !already, nil
}

// UnblockDomain 移除本机 DNS 拦截域名。
func (e *selfFirewallEngine) UnblockDomain(rawDomain string) (normDomain string, removed bool, err error) {
	if e == nil {
		return "", false, errors.New("selfFirewall engine unavailable")
	}
	nd, nerr := normalizeSelfDNSBlockDomain(rawDomain)
	if nerr != nil {
		return "", false, &selfFirewallValidationError{
			Code:   "bad params",
			Detail: nerr.Error(),
		}
	}
	now := time.Now().Unix()
	e.mu.Lock()
	removed = e.blockedDomains[nd]
	var saveErr error
	if removed {
		saveErr = e.saveDomainLocked(nd, false, now)
	}
	e.mu.Unlock()
	if saveErr != nil {
		return nd, false, saveErr
	}
	if removed {
		e.syncDirty.Store(true)
	}
	dpErr := e.syncDataplane()
	if removed {
		e.notifyLeakGuardChanged()
	}
	if dpErr != nil {
		if !removed {
			return nd, false, dpErr
		}
		return nd, removed, fmt.Errorf("%w: %w", errSelfFirewallCommitted, dpErr)
	}
	return nd, removed, nil
}

func (e *selfFirewallEngine) notifyLeakGuardChanged() {
	if e == nil || e.srv == nil {
		return
	}
	if v, ok := v6Registry.Load(e.srv); ok {
		if st, ok2 := v.(*v6ServerState); ok2 && st != nil && st.leakGuard != nil {
			cb := readConnBlocks(e.srv.hncDir)
			st.leakGuard.mu.Lock()
			st.leakGuard.recomputeEventsBlockedLocked(cb)
			st.leakGuard.mu.Unlock()
			st.leakGuard.notifySSEChanged()
		}
	}
}

func isSelfCleartextHTTPPort(port int) bool {
	for _, p := range selfFirewallCleartextPorts {
		if port == p {
			return true
		}
	}
	return false
}

// IsDomainBlocked 判断目标域名是否命中 HNC_SELF_DNS 本机封禁集（含精确域名及全部子域）。
func (e *selfFirewallEngine) IsDomainBlocked(host string) bool {
	if e == nil {
		return false
	}
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for cur := h; ; {
		if e.blockedDomains[cur] {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

func (e *selfFirewallEngine) effectiveUIDRule(uid int) (SelfFirewallUIDRule, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.effectiveUIDRuleLocked(uid)
}

func (e *selfFirewallEngine) effectiveUIDRuleLocked(uid int) (SelfFirewallUIDRule, bool) {
	r, ok := e.uidRules[uid]
	if !ok {
		r, ok = e.uidRules[selfHostUID(uid)]
	}
	return r, ok
}

// IsHostEventBlocked 综合判定 LeakGuard 本机事件是否已被本机 DNS 拦截或该应用 UID 防火墙规则阻断。
func (e *selfFirewallEngine) IsHostEventBlocked(uid int, dstHost, dstIP string, dstPort int, proto string) bool {
	if e == nil {
		return false
	}
	if dstHost != "" && e.IsDomainBlocked(dstHost) {
		return true
	}
	if isProtectedSelfFirewallSystemUID(uid) || uid > selfFirewallMaxAppUID {
		return false
	}
	r, ok := e.effectiveUIDRule(uid)
	if !ok {
		return false
	}

	switch r.Mode {
	case SelfFirewallModeBlockAll:
		return true
	case SelfFirewallModeBlockCleartext:
		lp := strings.ToLower(strings.TrimSpace(proto))
		if (lp == "" || lp == "http" || lp == "tcp") && (dstPort == 0 || isSelfCleartextHTTPPort(dstPort)) {
			return true
		}
	}

	if dstIP != "" && len(r.BlockTargets) > 0 {
		if addr, err := netip.ParseAddr(strings.TrimSpace(dstIP)); err == nil {
			canonIP := addr.Unmap().String()
			for _, tgt := range r.BlockTargets {
				pt, perr := parseAndValidateSelfBlockTarget(tgt)
				if perr != nil {
					continue
				}
				if pt.IP == canonIP && (pt.Port == 0 || pt.Port == dstPort) {
					return true
				}
			}
		}
	}
	return false
}

// BlockedDomainCount 返回当前 HNC_SELF_DNS 已封禁的本机域名总数。
func (e *selfFirewallEngine) BlockedDomainCount() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	n := len(e.blockedDomains)
	e.mu.Unlock()
	return n
}

func (s *server) selfFirewallBlockedDomainCount() int {
	if s == nil {
		return 0
	}
	if v, ok := v6Registry.Load(s); ok {
		if st, ok2 := v.(*v6ServerState); ok2 && st != nil && st.selfFirewall != nil {
			return st.selfFirewall.BlockedDomainCount()
		}
	}
	return 0
}

func (e *selfFirewallEngine) snapshotPayload(selected ...int) map[string]any {
	if e == nil {
		return map[string]any{
			"ok":                 false,
			"error":              "configuration unavailable",
			"config_available":   false,
			"snapshot_stale":     false,
			"last_sync_error":    "本机防火墙引擎不可用",
			"updated_at":         int64(0),
			"uid_rules":          []SelfFirewallUIDRule{},
			"blocked_domains":    []string{},
			"protected_packages": append([]string(nil), selfFirewallProtectedPackages...),
			"sync_dirty":         true,
		}
	}
	e.mu.Lock()
	rules, domains, updatedAt := e.sortedSnapshotLocked()
	reselect := slices.Clone(e.reselectUIDs)
	var active SelfFirewallUIDRule
	if len(selected) > 0 {
		active, _ = e.effectiveUIDRuleLocked(selected[0])
	}
	available, stale, lastErr := e.loadErr == nil, e.loadErr != nil && e.diskSource != nil, e.lastSyncErr
	dirty := e.syncDirty.Load()
	e.mu.Unlock()
	var index *appPackageCatalog
	packagesRead := false
	for i := range rules {
		cleanPkg := stripSyntheticSelfFirewallPkg(rules[i].Pkg)
		if cleanPkg != rules[i].Pkg {
			rules[i].Pkg = cleanPkg
		}
		if rules[i].Pkg == "" || isPlaceholderSelfAppName(rules[i].AppName, rules[i].Pkg, rules[i].UID) {
			if !packagesRead {
				index, _ = e.packages()
				packagesRead = true
			}
			pkg, appName, _ := e.resolveAppMetadataFrom(rules[i].UID, rules[i].Pkg, rules[i].AppName, index.byUID(rules[i].UID))
			if rules[i].Pkg == "" && pkg != "" {
				rules[i].Pkg = pkg
			}
			if appName != "" {
				rules[i].AppName = appName
			}
		}
		if rules[i].DisplayName == "" && rules[i].AppName != "" {
			rules[i].DisplayName = rules[i].AppName
		}
	}
	out := map[string]any{
		"ok":                   available,
		"config_available":     available,
		"snapshot_stale":       stale,
		"updated_at":           updatedAt,
		"uid_rules":            rules,
		"reselect_uids":        reselect,
		"blocked_domains":      domains,
		"protected_packages":   append([]string(nil), selfFirewallProtectedPackages...),
		"uid_rule_count":       len(rules),
		"blocked_domain_count": len(domains),
		"sync_dirty":           dirty,
	}
	if !available {
		out["error"] = "configuration unavailable"
	} else if len(selected) > 0 {
		out["effective_mode"] = SelfFirewallModeAllow
		if active.UID != 0 {
			out["effective_mode"] = active.Mode
			if active.UID != selected[0] {
				out["inherited_from"] = active.UID
			}
		}
	}
	if lastErr != "" {
		out["last_sync_error"] = lastErr
	}
	return out
}

func (e *selfFirewallEngine) summary() map[string]any {
	if e == nil {
		return map[string]any{}
	}
	e.mu.Lock()
	uidCnt := len(e.uidRules)
	domCnt := len(e.blockedDomains)
	updatedAt := e.updatedAt
	lastErr := e.lastSyncErr
	available, stale, dirty := e.loadErr == nil, e.loadErr != nil && e.diskSource != nil, e.syncDirty.Load()
	var cleartextCnt, cellularCnt, blockAllCnt, ipTargetOnlyCnt int
	for _, r := range e.uidRules {
		switch r.Mode {
		case SelfFirewallModeBlockCleartext:
			cleartextCnt++
		case SelfFirewallModeBlockCellular:
			cellularCnt++
		case SelfFirewallModeBlockAll:
			blockAllCnt++
		case SelfFirewallModeAllow:
			if len(r.BlockTargets) > 0 {
				ipTargetOnlyCnt++
			}
		}
	}
	e.mu.Unlock()
	out := map[string]any{
		"active":               uidCnt > 0 || domCnt > 0,
		"uid_rule_count":       uidCnt,
		"blocked_domain_count": domCnt,
		"block_cleartext_apps": cleartextCnt,
		"block_cellular_apps":  cellularCnt,
		"block_all_apps":       blockAllCnt,
		"ip_target_only_apps":  ipTargetOnlyCnt,
		"apply_commits":        e.applyCommits.Load(),
		"guard_rejects":        e.guardRejects.Load(),
		"sync_dirty":           dirty,
		"config_available":     available,
		"snapshot_stale":       stale,
		"updated_at":           updatedAt,
	}
	if lastErr != "" {
		out["last_sync_error"] = lastErr
	}
	e.triggerAsyncReconcile(5 * time.Second)
	return out
}

// ── HTTP API (/api/local_apps/firewall, /api/v6/local_apps/firewall) 与 /api/action 分发 ──

func parseFlexibleTargetStrings(raw string) []string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "[") {
		var arr []string
		if json.Unmarshal([]byte(s), &arr) == nil {
			if arr == nil {
				return []string{}
			}
			return arr
		}
	}
	return []string{s}
}

func parseExplicitTargetStrings(raw string) []string {
	out := parseFlexibleTargetStrings(raw)
	if out == nil {
		return []string{}
	}
	return out
}

func firstNonEmptyParam(p map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(p[k]); v != "" {
			return v
		}
	}
	return ""
}

func selfFirewallParamTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

var errSelfFirewallCommitted = errors.New("本机防火墙配置已保存，执行失败")

func selfFirewallWriteFailure(err error) actionResp {
	r := actionResp{OK: false, Error: "apply failed", Detail: err.Error()}
	if errors.Is(err, errSelfFirewallCommitted) {
		return r.withStatus(actionStatusPartial).withStep("config", actionStepApplied).withStep("firewall", actionStepFailed)
	}
	return r.withStatus(actionStatusFailed).withStep("config", actionStepFailed).withStep("firewall", actionStepSkipped)
}

// dispatchSelfFirewallAction 处理 POST /api/action 中的 5 个本机防火墙动作。
func dispatchSelfFirewallAction(s *server, action string, p map[string]string) actionResp {
	if s == nil {
		return actionResp{OK: false, Error: "internal error", Detail: "server unavailable"}
	}
	eng := s.v6State().selfFirewall

	mapErrToActionResp := func(err error) actionResp {
		var verr *selfFirewallValidationError
		if errors.As(err, &verr) {
			return actionResp{OK: false, Error: verr.Code, Detail: verr.Detail}
		}
		var gerr *selfFirewallGuardError
		if errors.As(err, &gerr) {
			b, _ := json.Marshal(map[string]any{
				"guard_level": gerr.Decision.Level,
				"vendor":      gerr.Decision.Vendor,
				"category":    gerr.Decision.Category,
				"domain":      gerr.Domain,
				"detail":      gerr.Decision.Detail,
			})
			return actionResp{OK: false, Error: "conflict", Detail: string(b)}
		}
		return selfFirewallWriteFailure(err)
	}

	var expected []string
	if raw, ok := p["packages"]; ok && (action == "self_firewall_set" || action == "self_firewall_remove") {
		if json.Unmarshal([]byte(raw), &expected) != nil || len(expected) == 0 {
			return actionResp{OK: false, Error: "bad params", Detail: "packages 必须是非空包名数组"}
		}
	}
	switch action {
	case "self_firewall_set":
		uidStr := strings.TrimSpace(p["uid"])
		uid, err := strconv.Atoi(uidStr)
		if err != nil {
			return actionResp{OK: false, Error: "bad params", Detail: "valid numeric uid is required"}
		}
		mode := strings.ToLower(strings.TrimSpace(p["mode"]))
		if mode == "" {
			return actionResp{OK: false, Error: "bad params", Detail: "mode is required"}
		}
		var targets []string
		if rawTgt, hasTgt := p["block_targets"]; hasTgt {
			targets = parseExplicitTargetStrings(rawTgt)
		}
		rule, _, serr := eng.SetUIDRule(uid, mode, p["pkg"], p["app_name"], targets, expected...)
		if serr != nil {
			return mapErrToActionResp(serr)
		}
		if rule == nil {
			if active, ok := eng.effectiveUIDRule(uid); ok && active.UID != uid {
				return actionResp{OK: true, Detail: fmt.Sprintf("uid=%d mode=%s inherited_from=%d", uid, active.Mode, active.UID)}
			}
			return actionResp{OK: true, Detail: fmt.Sprintf("uid=%d mode=allow (rule removed)", uid)}
		}
		return actionResp{OK: true, Detail: fmt.Sprintf("uid=%d mode=%s applied", rule.UID, rule.Mode)}

	case "self_firewall_remove":
		uidStr := strings.TrimSpace(p["uid"])
		uid, err := strconv.Atoi(uidStr)
		if err != nil {
			return actionResp{OK: false, Error: "bad params", Detail: "valid numeric uid is required"}
		}
		if p["pkg"] != "" || expected != nil {
			if _, _, err := eng.confirmUIDSelection(uid, stripSyntheticSelfFirewallPkg(p["pkg"]), expected, true); err != nil {
				return mapErrToActionResp(err)
			}
		}
		removed, rerr := eng.RemoveUIDRule(uid)
		if rerr != nil {
			return mapErrToActionResp(rerr)
		}
		if active, ok := eng.effectiveUIDRule(uid); ok && active.UID != uid {
			return actionResp{OK: true, Detail: fmt.Sprintf("uid=%d removed=%v mode=%s inherited_from=%d", uid, removed, active.Mode, active.UID)}
		}
		return actionResp{OK: true, Detail: fmt.Sprintf("uid=%d removed=%v", uid, removed)}

	case "self_firewall_clear":
		rmUIDs, rmDoms, cerr := eng.ClearAll(p["scope"])
		if cerr != nil {
			return mapErrToActionResp(cerr)
		}
		return actionResp{OK: true, Detail: fmt.Sprintf("cleared uid_rules=%d blocked_domains=%d", rmUIDs, rmDoms)}

	case "self_dns_block":
		dom := firstNonEmptyParam(p, "domain", "dst_host", "value")
		if dom == "" {
			return actionResp{OK: false, Error: "bad params", Detail: "domain is required"}
		}
		force := selfFirewallParamTruthy(p["force"])
		nd, _, _, berr := eng.BlockDomain(dom, force)
		if berr != nil {
			return mapErrToActionResp(berr)
		}
		return actionResp{OK: true, Detail: "self dns blocked: " + nd}

	case "self_dns_unblock":
		dom := firstNonEmptyParam(p, "domain", "dst_host", "value")
		if dom == "" {
			return actionResp{OK: false, Error: "bad params", Detail: "domain is required"}
		}
		nd, _, uerr := eng.UnblockDomain(dom)
		if uerr != nil {
			return mapErrToActionResp(uerr)
		}
		return actionResp{OK: true, Detail: "self dns unblocked: " + nd}

	default:
		return actionResp{OK: false, Error: "unknown action"}
	}
}

// apiSelfFirewall GET/POST /api/local_apps/firewall (及 /api/v6/local_apps/firewall)
func (s *server) apiSelfFirewall(w http.ResponseWriter, r *http.Request) {
	eng := s.v6State().selfFirewall
	if r.Method == http.MethodGet {
		var selected []int
		if raw := r.URL.Query().Get("uid"); raw != "" {
			uid, err := strconv.Atoi(raw)
			if err != nil || uid < 0 || uid > selfFirewallMaxAppUID {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params"})
				return
			}
			selected = []int{uid}
		}
		eng.refreshDiskStatus()
		writeSelfFirewallSnapshot(w, eng, selected...)
		return
	}
	s.requireMutation(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Action       string          `json:"action"`
			UID          *int            `json:"uid"`
			Pkg          string          `json:"pkg"`
			Packages     []string        `json:"packages"`
			AppName      string          `json:"app_name"`
			Mode         string          `json:"mode"`
			BlockTargets json.RawMessage `json:"block_targets"`
			Domain       string          `json:"domain"`
			DstHost      string          `json:"dst_host"`
			Scope        string          `json:"scope"`
			Force        bool            `json:"force"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad json", "detail": err.Error()})
			return
		}

		writeErr := func(err error) {
			var verr *selfFirewallValidationError
			if errors.As(err, &verr) {
				status := http.StatusBadRequest
				if verr.Code == "conflict" {
					status = http.StatusConflict
				}
				writeJSON(w, status, map[string]any{
					"ok":          false,
					"error":       verr.Code,
					"reason_code": verr.Code,
					"detail":      verr.Detail,
				})
				return
			}
			var gerr *selfFirewallGuardError
			if errors.As(err, &gerr) {
				errCode := "guard_warn_confirm"
				if gerr.Decision.Level == leakGuardLevelHardBlock {
					errCode = "guard_hard_block"
				}
				writeJSON(w, http.StatusConflict, map[string]any{
					"ok":               false,
					"error":            errCode,
					"guard_level":      gerr.Decision.Level,
					"requires_confirm": gerr.Decision.Level == leakGuardLevelWarnConfirm,
					"vendor":           gerr.Decision.Vendor,
					"category":         gerr.Decision.Category,
					"domain":           gerr.Domain,
					"detail":           gerr.Decision.Detail,
				})
				return
			}
			writeActionResp(w, http.StatusInternalServerError, selfFirewallWriteFailure(err))
		}

		var parsedTargets []string
		if len(req.BlockTargets) > 0 && string(bytes.TrimSpace(req.BlockTargets)) != "null" {
			var arr []string
			if json.Unmarshal(req.BlockTargets, &arr) == nil {
				if arr == nil {
					parsedTargets = []string{}
				} else {
					parsedTargets = arr
				}
			} else {
				var single string
				if json.Unmarshal(req.BlockTargets, &single) == nil {
					parsedTargets = parseExplicitTargetStrings(single)
				} else {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "block_targets must be array of strings or comma-separated string"})
					return
				}
			}
		}

		act := strings.ToLower(strings.TrimSpace(req.Action))
		if act == "" {
			if req.UID != nil {
				act = "self_firewall_set"
			} else if req.Domain != "" || req.DstHost != "" {
				act = "self_dns_block"
			}
		}

		if !s.lockActionForHTTP(w, r) {
			return
		}
		defer s.actionMu.Unlock()
		switch act {
		case "set", "self_firewall_set":
			if req.UID == nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "uid is required"})
				return
			}
			if _, _, err := eng.SetUIDRule(*req.UID, req.Mode, req.Pkg, req.AppName, parsedTargets, req.Packages...); err != nil {
				writeErr(err)
				return
			}
		case "remove", "self_firewall_remove":
			if req.UID == nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bad params", "detail": "uid is required"})
				return
			}
			if req.Pkg != "" || req.Packages != nil {
				if _, _, err := eng.confirmUIDSelection(*req.UID, stripSyntheticSelfFirewallPkg(req.Pkg), req.Packages, true); err != nil {
					writeErr(err)
					return
				}
			}
			if _, err := eng.RemoveUIDRule(*req.UID); err != nil {
				writeErr(err)
				return
			}
		case "clear", "self_firewall_clear":
			if _, _, err := eng.ClearAll(req.Scope); err != nil {
				writeErr(err)
				return
			}
		case "dns_block", "self_dns_block":
			dom := strings.TrimSpace(req.Domain)
			if dom == "" {
				dom = strings.TrimSpace(req.DstHost)
			}
			if _, _, _, err := eng.BlockDomain(dom, req.Force); err != nil {
				writeErr(err)
				return
			}
		case "dns_unblock", "self_dns_unblock":
			dom := strings.TrimSpace(req.Domain)
			if dom == "" {
				dom = strings.TrimSpace(req.DstHost)
			}
			if _, _, err := eng.UnblockDomain(dom); err != nil {
				writeErr(err)
				return
			}
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":     false,
				"error":  "bad params",
				"detail": "action must be self_firewall_set|self_firewall_remove|self_firewall_clear|self_dns_block|self_dns_unblock",
			})
			return
		}

		if req.UID != nil && (act == "set" || act == "self_firewall_set" || act == "remove" || act == "self_firewall_remove") {
			writeSelfFirewallSnapshot(w, eng, *req.UID)
			return
		}
		writeSelfFirewallSnapshot(w, eng)
	})(w, r)
}

func writeSelfFirewallSnapshot(w http.ResponseWriter, e *selfFirewallEngine, selected ...int) {
	result := e.snapshotPayload(selected...)
	code := http.StatusOK
	if result["config_available"] == false {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, result)
}
