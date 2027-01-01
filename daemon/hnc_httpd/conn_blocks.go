// conn_blocks.go — v5.16 按设备封锁域名 / IP(从「实时连接」里一键封锁)
//
//   data/conn_blocks.json: {"items":[{"mac","kind":"domain"|"ip","value","label","ts"}]}
//   run/conn_blocks.flat:  展开后的 "<mac> <ip>" 每行一条, 交给 bin/connblock_sync.sh
//   run/conn_blocks.dns:   v5.18 DNS 层: "<mac> <domain>" 每行一条(域名封锁项原样)
//   run/connblock_caps.json: 脚本写的能力探测结果 {"dns_layer":bool,"dns_layer_v6":bool,"checked":ts}
//
// IP 层: 域名按 dpid 的 DNS/SNI 反查表(run/dpi_ipname.json)展开: 名字等于该域名
// 或是它的子域名的 IP 全部拦掉。App 换 IP 时反查表会更新, 后台(AppUsageLoop 每
// 10 秒)重新展开, 结果变了才重跑脚本。局限: 反查表里还没出现过的新 IP 在第一次
// 连接时拦不住, 直到 DNS/SNI 被看到。
// DNS 层(v5.18): 同时丢弃这台设备对该域名(及子域名)的 DNS 查询(udp/tcp 53,
// iptables -m string 匹配 DNS 线格式 qname 后缀), 让新 IP 根本解析不出来, 补上
// IP 层的首连空窗。内核无 xt_string 时脚本静默退回只有 IP 层。

package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

type connBlock struct {
	// 仅派生项携带。手工添加的域名始终是独立的完整后缀。
	exact      bool
	exceptions *domainExceptions
	MAC        string `json:"mac"`
	Kind       string `json:"kind"` // domain | ip
	Value      string `json:"value"`
	Label      string `json:"label,omitempty"`
	Ts         int64  `json:"ts"`
	Owner      string `json:"owner,omitempty"`
	OwnerID    string `json:"owner_id,omitempty"`
	// v6.x 派生封锁项(app_time.go, 不落 conn_blocks.json, 每次展开时现算):
	//   source = "app_time"(应用时长用完, until = 本地次日 0 点自动失效) | "category"(按类别封锁)
	//   ref    = app_id / category
	Source string `json:"source,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Until  int64  `json:"until,omitempty"`
}

type connBlockFile struct {
	Items []connBlock `json:"items"`
}

const connBlockMaxItems = 200
const connBlockMaxIPsPerDomain = 200

var connBlockMu sync.Mutex // 串行化读改写 + 展开/同步

func connBlocksPath(hncDir string) string { return filepath.Join(hncDir, "data", "conn_blocks.json") }
func connBlocksFlat(hncDir string) string { return filepath.Join(hncDir, "run", "conn_blocks.flat") }
func connBlocksDNS(hncDir string) string  { return filepath.Join(hncDir, "run", "conn_blocks.dns") }

// isNonExpandableBlockIP 检查是否属于严禁展开进防火墙封锁链的私网、回环、链路本地、多播、
// 运营商级 NAT(CGNAT 100.64.0.0/10)或透明代理 Fake-IP(198.18.0.0/15, fc00::/18)地址。
func isNonExpandableBlockIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) {
			return true
		}
		// RFC 6598 CGNAT: 100.64.0.0/10
		if b[0] == 100 && (b[1]&0xc0) == 64 {
			return true
		}
		// RFC 2544 / 透明代理 Fake-IP: 198.18.0.0/15
		if b[0] == 198 && (b[1]&0xfe) == 18 {
			return true
		}
	}
	return false
}

// 普通后缀继续使用两列格式。三列的首列限定 exact、except 或 except-exact。
// 先合并同设备的所有独立意图。任何一项仍明确要求拦截，就不能被另一项豁免。
func expandConnBlockDomains(f connBlockFile) []string {
	type selector struct {
		mac, host string
		exact     bool
	}
	positives := make(map[selector][]*domainExceptions)
	exceptions := make(map[selector]bool)
	for _, it := range f.Items {
		if it.Kind != "domain" || !validMAC(it.MAC) {
			continue
		}
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(it.Value)), ".")
		if len(d) > 253 || !domainRe.MatchString(d) {
			continue
		}
		key := selector{it.MAC, d, it.exact}
		positives[key] = append(positives[key], it.exceptions)
		if it.exceptions != nil {
			for h := range it.exceptions.suffix {
				exceptions[selector{it.MAC, h, false}] = true
			}
			for h := range it.exceptions.exact {
				exceptions[selector{it.MAC, h, true}] = true
			}
		}
	}
	keys := make([]selector, 0, len(positives)+len(exceptions))
	for k := range positives {
		keys = append(keys, k)
	}
	for k := range exceptions {
		if _, ok := positives[k]; ok {
			continue
		}
		covered := false
		for h := k.host; h != "" && !covered; h = parentDomain(h) {
			for _, e := range positives[selector{k.mac, h, false}] {
				if e == nil {
					covered = true
					break
				}
				_, exclude := closestDomain(e.suffix, k.host)
				if !exclude && (!k.exact || !e.exact[k.host]) {
					covered = true
					break
				}
			}
		}
		if !covered {
			keys = append(keys, k)
		}
	}
	// 内核按顺序处理，先全局手工规则，再从具体名字到父域，同名先精确后后缀。
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.mac != b.mac {
			return a.mac < b.mac
		}
		if len(a.host) != len(b.host) {
			return len(a.host) > len(b.host)
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.exact && !b.exact
	})
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		prefix := ""
		if _, block := positives[k]; !block {
			prefix = "except "
			if k.exact {
				prefix = "except-exact "
			}
		} else if k.exact {
			prefix = "exact "
		}
		out = append(out, prefix+k.mac+" "+k.host)
	}
	return out
}

// connBlockDNSLayer DNS 层能力: available | unavailable | unknown(还没探测过)
func connBlockDNSLayer(hncDir string) string {
	b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "connblock_caps.json"), 16<<10)
	if err != nil {
		return "unknown"
	}
	var c struct {
		DNSLayer *bool `json:"dns_layer"`
	}
	if json.Unmarshal(b, &c) != nil || c.DNSLayer == nil {
		return "unknown"
	}
	if *c.DNSLayer {
		return "available"
	}
	return "unavailable"
}

func joinLines(lines []string) string {
	s := strings.Join(lines, "\n")
	if len(lines) > 0 {
		s += "\n"
	}
	return s
}

func readConnBlocks(hncDir string) connBlockFile {
	b, err := filterConfigBytes(hncDir, connBlocksPath(hncDir), false)
	if err != nil {
		return connBlockFile{}
	}
	f, _ := decodeConnBlocks(b)
	return f
}

// expandConnBlocks 把封锁项展开成排好序的 "mac ip" 行。
// 死定律五: 域名规则反查出的候选 IP 若属于私网/CGNAT/Fake-IP 或共享 CDN/大厂云网关,
// 仅保留精确 DNS/SNI 域名阻断, 严禁自动展开进 HNC_CONNBLK 防火墙链导致连坐断流!
func (s *server) expandConnBlocks(f connBlockFile) []string {
	ips, _ := s.expandConnBlockTargets(f)
	return ips
}

// 全热点 IP 按真实客户逐 MAC 展开以绕开受保护的设备。
// 无客户时仍有待执行意图，不能将空表读回当作该 IP 已被封锁。
func (s *server) expandConnBlockTargets(f connBlockFile) ([]string, bool) {
	var names map[string]ipName
	var globalMACs []string
	var globalMACsLoaded bool
	targetMACsFor := func(mac string) []string {
		m := strings.ToLower(strings.TrimSpace(mac))
		if m != "00:00:00:00:00:00" {
			return []string{m}
		}
		if !globalMACsLoaded {
			globalMACsLoaded = true
			if s != nil {
				for dm := range s.deviceIPsByMAC() {
					dm = strings.ToLower(strings.TrimSpace(dm))
					if validMAC(dm) && dm != allHotspotMAC && !isSimMAC(dm) && !isProtectedMAC(s.hncDir, dm) {
						globalMACs = append(globalMACs, dm)
					}
				}
				sort.Strings(globalMACs)
			}
		}
		return globalMACs
	}

	set := map[string]bool{}
	pending := false
	for _, it := range f.Items {
		macList := targetMACsFor(it.MAC)
		if len(macList) == 0 {
			if it.Kind == "ip" && it.MAC == allHotspotMAC {
				pending = true
			}
			continue
		}
		switch it.Kind {
		case "ip":
			if ip := net.ParseIP(it.Value); ip != nil && !isNonExpandableBlockIP(it.Value) {
				ipCanon := ip.String()
				for _, m := range macList {
					set[m+" "+ipCanon] = true
				}
			}
		case "domain":
			if names == nil {
				names = s.loadIPNames()
			}
			d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(it.Value)), ".")
			if d == "" {
				continue
			}
			type ipCand struct {
				ip, client string
				ts         int64
			}
			var cands []ipCand
			for ip, nm := range names {
				if len(macList) == 1 && !dpiOwnerMatches(nm.Client, macList[0], "") {
					continue
				}
				h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(nm.Name)), ".")
				if !it.matchesDomain(h, d) {
					continue
				}
				if isNonExpandableBlockIP(ip) {
					continue
				}
				if shared, _ := detectSharedInfraTarget(s, h, ip); shared {
					continue
				}
				if h != d {
					if shared, _ := detectSharedInfraTarget(s, d, ip); shared {
						continue
					}
				}
				if parsed := net.ParseIP(ip); parsed != nil {
					cands = append(cands, ipCand{ip: parsed.String(), client: nm.Client, ts: nm.Ts})
				}
			}
			sort.Slice(cands, func(i, j int) bool {
				if cands[i].ts != cands[j].ts {
					return cands[i].ts > cands[j].ts
				}
				return cands[i].ip < cands[j].ip
			})
			if len(cands) > connBlockMaxIPsPerDomain {
				cands = cands[:connBlockMaxIPsPerDomain]
			}
			for _, c := range cands {
				for _, m := range macList {
					if dpiOwnerMatches(c.client, m, "") {
						set[m+" "+c.ip] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, pending
}

type offloadGuardAsyncSlot struct {
	mu      sync.Mutex
	running bool
	pending bool
}

var (
	offloadGuardAsyncSlots sync.Map // map[string]*offloadGuardAsyncSlot
	offloadGuardAsyncWG    sync.WaitGroup
)

func triggerOffloadGuardApplyAsync(hncDir string) {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return
	}
	script := filepath.Join(hncDir, "bin", "hnc_offload_guard.sh")
	if st, err := os.Stat(script); err != nil || st.IsDir() {
		return
	}
	raw, _ := offloadGuardAsyncSlots.LoadOrStore(hncDir, &offloadGuardAsyncSlot{})
	slot := raw.(*offloadGuardAsyncSlot)
	slot.mu.Lock()
	if slot.running {
		slot.pending = true
		slot.mu.Unlock()
		return
	}
	slot.running = true
	slot.pending = false
	offloadGuardAsyncWG.Add(1)
	slot.mu.Unlock()

	go func(dir string, sl *offloadGuardAsyncSlot) {
		defer offloadGuardAsyncWG.Done()
		for {
			if st, err := os.Stat(filepath.Join(dir, "bin", "hnc_offload_guard.sh")); err == nil && !st.IsDir() {
				_, _ = runBin(dir, "hnc_offload_guard.sh", "apply")
			}
			sl.mu.Lock()
			if sl.pending {
				sl.pending = false
				sl.mu.Unlock()
				continue
			}
			sl.running = false
			sl.mu.Unlock()
			return
		}
	}(hncDir, slot)
}

func waitOffloadGuardAsyncIdle() {
	offloadGuardAsyncWG.Wait()
}

var domainRe = suffixRe

// connBlocksFor 某台设备的封锁项(给 /api/connections 与设备卡用)
func connBlocksFor(hncDir, mac string) []connBlock {
	mac = strings.ToLower(strings.TrimSpace(mac))
	var out []connBlock
	for _, it := range readConnBlocks(hncDir).Items {
		if strings.ToLower(strings.TrimSpace(it.MAC)) == mac {
			it.MAC = mac
			out = append(out, it)
		}
	}
	return out
}
