package dataplan

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"hnc.io/dpid/runfs"
)

const maxAppMapSize = 2 << 20
const maxQoSIPs = 1000 // 每个地址族的计划上限，dpid 反查表总上限 2000

// ReadAppMap 供两条计划生成路径共用。异常、超大或非普通文件均不产生 IP 规则。
func ReadAppMap(path string) []byte {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxAppMapSize {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxAppMapSize+1))
	if err != nil || len(b) > maxAppMapSize {
		return nil
	}
	return b
}

// CurrentAppQoSIPLines 将动态分类绑定到读取前后的同一热点会话。
// 切换中或无可用分类时保留设备队列，去掉所有远端 IP 行。
func CurrentAppQoSIPLines(runDir string, now int64) string {
	session := runfs.HotspotSession(runDir)
	if session == "" {
		return ""
	}
	lines := AppQoSIPLines(ReadAppMap(filepath.Join(runDir, "ip_app_map.json")), now)
	if lines == "" || runfs.HotspotSession(runDir) != session {
		return ""
	}
	if session == runfs.LegacySession {
		return lines
	}
	return "epoch " + session + "\n" + lines
}

// AppQoSTier 保持全局分类的实时、交互和后台三档语义。
func AppQoSTier(category string) int {
	c := strings.ToLower(strings.TrimSpace(category))
	switch {
	case strings.HasPrefix(c, "game"), strings.Contains(c, "voip"), c == "call", strings.HasPrefix(c, "sdk-tencent-game"):
		return 1
	case c == "download", c == "cloud", c == "update", strings.HasPrefix(c, "p2p"),
		c == "system", strings.HasPrefix(c, "system-"), strings.HasPrefix(c, "system_"),
		strings.Contains(c, "telemetry"), c == "ads", c == "ad-sdk", strings.HasPrefix(c, "sdk"):
		return 3
	default:
		return 2
	}
}

// AppQoSIPLines 同一远端 IP 只有一个可信档位才下发，其他情况沿用默认交互档。
// 生成时间与每条观察都须新鲜，不能让持续写入的快照为已过期的 IP 续期。
func AppQoSIPLines(raw []byte, now int64) string {
	var m struct {
		Generated int64 `json:"generated_ts"`
		Entries   []struct {
			IP        string `json:"ip"`
			Category  string `json:"category"`
			Seen      int64  `json:"last_seen"`
			Inferred  bool   `json:"inferred"`
			Ambiguous bool   `json:"ambiguous"`
		} `json:"entries"`
	}
	fresh := func(ts int64) bool { return ts > 0 && now-300 <= ts && ts <= now+5 }
	if len(raw) > maxAppMapSize || json.Unmarshal(raw, &m) != nil || !fresh(m.Generated) || len(m.Entries) > 2000 {
		return ""
	}
	tiers := make(map[string]int, len(m.Entries))
	for _, e := range m.Entries {
		if !fresh(e.Seen) {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(e.IP))
		ip = ip.Unmap()
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || fakeQoSIPv4.Contains(ip) {
			continue
		}
		tier := AppQoSTier(e.Category)
		key := ip.String()
		old, exists := tiers[key]
		if e.Ambiguous || e.Inferred || (exists && old != tier) {
			tier = 2
		}
		tiers[key] = tier
	}
	var v4, v6 []string
	for ip, tier := range tiers {
		if tier == 2 {
			continue
		}
		if !strings.Contains(ip, ":") {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	var b strings.Builder
	for _, ips := range [][]string{v4, v6} {
		sort.Strings(ips)
		if len(ips) > maxQoSIPs {
			ips = ips[:maxQoSIPs]
		}
		for _, ip := range ips {
			fmt.Fprintf(&b, "ip %d %s\n", tiers[ip], ip)
		}
	}
	return b.String()
}

var fakeQoSIPv4 = netip.MustParsePrefix("198.18.0.0/15")
