// app_limit_shared.go — v5.20 应用限速 vs 共享 CDN IP
//
// 应用限速按"目的 IP"分类: apply_app_limits.sh 把 run/ip_app_map.flat 里归到
// 该应用的 IP 全部打上 mark。ip_app_map 是"后写者胜", 一个 CDN IP 往往同时服务
// 多个 App —— 把这种 IP 也算进 A 的限速, B 会被一起限速。
//
// 共享判据(与 bin/apply_app_limits.sh 的 split_app_ips 同一套规则, 两边同步改):
//
//	dpid 的 IP→域名反查表 run/dpi_ipname.json 对该 IP 归出的 app 非空且 ≠ 本应用
//	→ 该 IP 至少被 2 个不同应用使用(ip_app_map 一个 + 反查表一个), 视为共享。
//	规则库里 category=cdn/cloud 的条目(Akamai / Cloudflare / 阿里云 / 腾讯云 …)
//	本身就是独立"应用", 反查到它们的 IP 同样命中该判据。
//
// 逃生口: rules.json 顶层 "app_limit_include_shared_ips": true → 不过滤(v5.19 行为)。
// 统计: GET /api/app_limits 每条限速带 {ips_total, ips_shared_skipped, ips_limited}。
package main

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
)

const (
	appLimitIncludeSharedKey    = "app_limit_include_shared_ips"
	ipAppMapFlatRelPath         = "run/ip_app_map.flat"
	appLimitSharedInfraSentinel = "__shared_infra__"
)

var (
	appCtlSharedOnce    sync.Once
	appCtlBuiltinShared *output.SharedInfra
	appLimitSharedOnce  sync.Once
	appLimitExtraShared *output.SharedInfra
	appLimitHintMu      sync.Mutex
	appLimitHintDir     string
)

// builtinAppCtlSharedInfra 内置多租户托管后缀与核心跨应用共享基础设施兜底名单(即使运行目录未同步 shared_infra.txt 仍生效)。
func builtinAppCtlSharedInfra() *output.SharedInfra {
	appCtlSharedOnce.Do(func() {
		const builtin = `
github.io
githubusercontent.com
githubassets.com
gitlab.io
bitbucket.io
gitee.io
pages.dev
workers.dev
vercel.app
netlify.app
herokuapp.com
appspot.com
azurewebsites.net
firebaseapp.com
web.app
cloudfunctions.net
run.app
pstatp.com
alicdn.com
aliyuncs.com
wechatpay.cn
mdap.alipay.com
mobilegw.alipay.com
akamaized.net
cloudfront.net
fastly.net
cloudflare-dns.com
alibabadns.com
dnspod.cn
myqcloud.com
tencentcos.cn
bytecdn.com
byteimg.com
`
		appCtlBuiltinShared = output.ParseSharedInfra([]byte(builtin))
	})
	return appCtlBuiltinShared
}

func builtinAppLimitOnlySharedInfra() *output.SharedInfra {
	appLimitSharedOnce.Do(func() {
		appLimitExtraShared = output.ParseSharedInfra([]byte("snssdk.com\n"))
	})
	return appLimitExtraShared
}

func noteAppLimitDir(hncDir string) {
	if hncDir == "" {
		return
	}
	for _, p := range sharedInfraPaths(hncDir) {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 {
			appLimitHintMu.Lock()
			appLimitHintDir = hncDir
			appLimitHintMu.Unlock()
			return
		}
	}
}

func resolveAppLimitInfraDir(hncDir string) string {
	if hncDir != "" {
		return hncDir
	}
	if env := strings.TrimSpace(os.Getenv("HNC_DIR")); env != "" {
		return env
	}
	appLimitHintMu.Lock()
	hint := appLimitHintDir
	appLimitHintMu.Unlock()
	return hint
}

// isAppCtlSharedOrMultiTenantDomain 判定域名是否命中 shared_infra.txt 或 github.io 等多租户共享后缀。
func isAppCtlSharedOrMultiTenantDomain(hncDir, host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if builtinAppCtlSharedInfra().Match(h) {
		return true
	}
	if si := loadGuardSharedInfra(resolveAppLimitInfraDir(hncDir)); si != nil && si.Match(h) {
		return true
	}
	return false
}

// appCtlForeignPaymentOwner 识别独立支付根域所属应用(如 alipay.com -> "alipay")。
// 限制 taobao 等异源应用或异源类别时, 绝不连坐封杀或限速独立支付根域。
func appCtlForeignPaymentOwner(host string) string {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return ""
	}
	switch {
	case h == "alipay.com" || strings.HasSuffix(h, ".alipay.com") ||
		h == "alipayobjects.com" || strings.HasSuffix(h, ".alipayobjects.com") ||
		h == "alipaydns.com" || strings.HasSuffix(h, ".alipaydns.com"):
		return "alipay"
	case h == "unionpay.com" || strings.HasSuffix(h, ".unionpay.com") ||
		h == "95516.com" || strings.HasSuffix(h, ".95516.com"):
		return "unionpay"
	case h == "paypal.com" || strings.HasSuffix(h, ".paypal.com") ||
		h == "paypalobjects.com" || strings.HasSuffix(h, ".paypalobjects.com"):
		return "paypal"
	}
	return ""
}

// appLimitIncludeShared 读 rules.json 顶层逃生口(缺省 false = 跳过共享 IP)。
func appLimitIncludeShared(hncDir string) bool {
	noteAppLimitDir(hncDir)
	b, err := readStatusFile(filepath.Join(hncDir, "data", "rules.json"), controlRulesMaxBytes)
	if err != nil {
		return false
	}
	var m map[string]interface{}
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	switch v := m[appLimitIncludeSharedKey].(type) {
	case bool:
		return v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "1", "on":
			return true
		}
	case float64:
		return v == 1
	}
	return false
}

// 仅显式、无端口的 IP 纠正适用于全部设备。空 MAC 属于历史缓存，只计入待确认数。
func appLimitOwnerKey(mac, app string) string { return mac + "|" + app }

func appLimitOwnerValid(mac string) bool {
	return validMAC(mac) && mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff" && !isSimMAC(mac)
}

func appLimitIPs(m map[string][]string, mac, app string) []string {
	mac = canonMAC(mac)
	if !appLimitOwnerValid(mac) {
		return nil
	}
	own, explicit := m[appLimitOwnerKey(mac, app)], m[appLimitOwnerKey("*", app)]
	if len(explicit) == 0 {
		return own
	}
	if len(own) == 0 {
		return explicit
	}
	seen := make(map[string]bool, len(own)+len(explicit))
	out := make([]string, 0, len(own)+len(explicit))
	for _, list := range [][]string{own, explicit} {
		for _, ip := range list {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

// loadIPAppFlat 读取 dpid 写的 "<ip> <app_id> <mac>"，按 MAC 和应用索引。
// 兼容旧两列以显示降级原因，不用无归属记录下发策略。与 shell 读同一份文件。
func loadIPAppFlat(hncDir string) map[string][]string {
	noteAppLimitDir(hncDir)
	out := map[string][]string{}
	session := dpiSession(hncDir)
	if session == "" {
		return out
	}
	f, err := os.OpenFile(filepath.Join(hncDir, ipAppMapFlatRelPath), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return out
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !runfs.ValidRegular(st) || st.Size() > 1<<20 || !freshDPIObservation(st.ModTime().Unix(), time.Now().Unix()) {
		return out
	}
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if (len(fs) != 2 && len(fs) != 3) || strings.HasPrefix(fs[0], "#") || !validAppID(fs[1]) {
			continue
		}
		mac := ""
		if len(fs) == 3 {
			mac = strings.ToLower(fs[2])
			if !appLimitOwnerValid(mac) {
				continue
			}
		}
		addr, err := netip.ParseAddr(fs[0])
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() {
			continue
		}
		fs[0] = addr.Unmap().String()
		key := appLimitOwnerKey(mac, fs[1])
		k := key + " " + fs[0]
		if seen[k] {
			continue
		}
		seen[k] = true
		out[key] = append(out[key], fs[0])
	}
	if sc.Err() != nil || !runfs.StillSource(filepath.Join(hncDir, ipAppMapFlatRelPath), st) || session != dpiSession(hncDir) {
		return map[string][]string{}
	}
	return out
}

// ipNameAppMap 把反查表压成 ip → app(与 apply_app_limits.sh 同步过滤 shared_infra.txt、多租户后缀及异源支付根域)。
func ipNameAppMap(names map[string]ipName) map[string]string {
	return ipNameAppMapForDir("", names)
}

func ipNameAppMapForDir(hncDir string, names map[string]ipName) map[string]string {
	out := make(map[string]string, len(names))
	for ip, n := range names {
		if n.Name != "" {
			if isAppCtlSharedOrMultiTenantDomain(hncDir, n.Name) || builtinAppLimitOnlySharedInfra().Match(n.Name) {
				out[ip] = appLimitSharedInfraSentinel
				continue
			}
			if payOwner := appCtlForeignPaymentOwner(n.Name); payOwner != "" && n.App != payOwner {
				out[ip] = payOwner
				continue
			}
		}
		if n.App != "" {
			out[ip] = n.App
		}
	}
	return out
}

// appLimitSplitShared 把 app 的候选 IP 分成 kept(会被限速)与 shared(跳过)。
// includeShared=true 时全部 kept。
func appLimitSplitShared(appID string, ips []string, nameApp map[string]string, includeShared bool) (kept, shared []string) {
	for _, ip := range ips {
		if !includeShared {
			if other := nameApp[ip]; other == appLimitSharedInfraSentinel || (other != "" && other != appID) {
				shared = append(shared, ip)
				continue
			}
		}
		kept = append(kept, ip)
	}
	return kept, shared
}

// appLimitView 是 /api/app_limits 的条目: 原配置 + v5.20 IP 统计。
type appLimitView struct {
	AppLimitItem
	IPsTotal         int    `json:"ips_total"`
	IPsSharedSkipped int    `json:"ips_shared_skipped"`
	IPsLimited       int    `json:"ips_limited"` // 旧接口的候选数别名，非内核回读。
	IPsUnscoped      int    `json:"ips_unscoped"`
	IPsCandidates    int    `json:"ips_candidates"`
	IPEffectVerified bool   `json:"ip_effect_verified"`
	IPStatsSource    string `json:"ip_stats_source"` // computed | sim
}

// appLimitViews 给每条限速算 IP 统计。items 中下标 >= realN 的是模拟环境条目(不统计)。
func appLimitViews(items []AppLimitItem, realN int, appIPs map[string][]string, nameApp map[string]string, includeShared bool) []appLimitView {
	out := make([]appLimitView, 0, len(items))
	for i, it := range items {
		v := appLimitView{AppLimitItem: it, IPStatsSource: "computed"}
		if i >= realN {
			v.IPStatsSource = "sim"
			out = append(out, v)
			continue
		}
		v.IPsUnscoped = len(appIPs[appLimitOwnerKey("", it.AppID)])
		ips := appLimitIPs(appIPs, it.MAC, it.AppID)
		kept, shared := appLimitSplitShared(it.AppID, ips, nameApp, includeShared)
		v.IPsTotal = len(ips)
		v.IPsSharedSkipped = len(shared)
		v.IPsCandidates = len(kept)
		v.IPsLimited = v.IPsCandidates
		out = append(out, v)
	}
	return out
}

// actionAppLimitSharedIPsSet · 逃生口开关
//
//	enabled  true = 共享 CDN IP 也纳入应用限速(旧行为, 可能误伤其他应用)
func actionAppLimitSharedIPsSet(hncDir string, p map[string]string) actionResp {
	enabled, ok := parseEnabledParam(p)
	if !ok {
		return actionResp{OK: false, Error: "bad params", Detail: "enabled must be true/false"}
	}
	val := "false"
	if enabled {
		val = "true"
	}
	if rc, out := runBin(hncDir, "json_set.sh", "top", appLimitIncludeSharedKey, val); rc != 0 {
		return actionResp{OK: false, Error: "rules.json write failed", Detail: strings.TrimSpace(out)}
	}
	return appLimitPending(hncDir, appLimitIncludeSharedKey+"="+val)
}
