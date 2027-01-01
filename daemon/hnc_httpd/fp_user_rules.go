// fp_user_rules.go — v6.x DPI v2: 用户纠正(「这条连接其实是 X」)→ 高优先级归属规则
//
// 存储 data/dpi_user_rules.json:
//
//	{"schema":1,"rules":[{"id","kind":"domain|ip|ja4","value","port","app_id","app_name",
//	  "category","mac","scope","created","expires"}]}
//
// 三种规则:
//   - domain: 后缀匹配连接目的 IP 的反查域名(dpi_ipname)。永久。
//   - ip:     目的 IP 精确匹配(/32 或 /128), port 可选(0 = 任意端口)。CDN 会轮换 IP,
//     所以 7 天后过期(dpiUserIPTTL)。
//   - ja4:    ClientHello 指纹。只用于「没有域名」的连接(不压过有域名的规则库命中);
//     学习表显示该指纹被多个应用/浏览器共用(纯度不够)时拒绝保存, 生效时也再查一次。
//
// 优先级(appForIPSrc / fpStore.attribute):
//
//	用户 ip+port / ip / domain 规则 > 规则库(ip_app_map、域名归类) > 用户 ja4 规则 >
//	学习到的指纹 > 种子指纹 > 共现推断 / VPN 启发式
//
// 生效: 规则集是包级原子指针(appForIP 无 server 上下文); 动作写盘后立即刷新,
// app_usage 每轮也按 mtime 重新加载(手工改文件也能跟上)。
//
// 动作(/api/action):
//
//	dpi_correct      {mac?, src_ip?, src_port?, proto?, dst_ip?, dst_port?, hotspot_session_ns?, name?, ja4?, app_id?, app_name?, category?, kinds?, scope?}
//	dpi_correct_list {}            → detail = JSON 数组(同 /api/dpi_fp 的 user_rules)
//	dpi_correct_del  {id} | {all:"true"}
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dpiUserIPTTL     = 7 * 24 * time.Hour
	dpiUserMaxRules  = 512
	dpiUserMaxBytes  = 1 << 20
	dpiUserMaxPerApp = 64
)

type dpiUserRule struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // domain | ip | ja4
	Value    string `json:"value"`
	Port     int    `json:"port,omitempty"`
	AppID    string `json:"app_id"`
	AppName  string `json:"app_name,omitempty"`
	Category string `json:"category,omitempty"`
	MAC      string `json:"mac,omitempty"`   // 旧规则只记录来源设备
	Scope    string `json:"scope,omitempty"` // device 限定该 MAC 的 IP+端口规则
	Created  int64  `json:"created"`
	Expires  int64  `json:"expires,omitempty"`
}

func (r *dpiUserRule) app() ipApp {
	n := r.AppName
	if n == "" {
		n = r.AppID
	}
	return ipApp{ID: r.AppID, Name: n, Category: r.Category}
}

func (r *dpiUserRule) live(now int64) bool { return r.Expires == 0 || r.Expires > now }

type dpiUserRuleFile struct {
	Schema int           `json:"schema"`
	Rules  []dpiUserRule `json:"rules"`
}

type dpiUserRuleSet struct {
	domain map[string]*dpiUserRule
	ip     map[string][]*dpiUserRule
	ja4    map[string]*dpiUserRule
	n      int
}

var dpiUserRulesCur atomic.Pointer[dpiUserRuleSet]

var dpiUserRulesCache struct {
	mu   sync.Mutex
	path string
	file os.FileInfo
}

func dpiUserRulesPath(hncDir string) string {
	return filepath.Join(hncDir, "data", "dpi_user_rules.json")
}

// 读取失败不能当作空表继续写，否则会覆盖用户已有的全部纠正。
func loadDPIUserRules(hncDir string) ([]dpiUserRule, error) {
	b, err := readDPIRulesFile(dpiUserRulesPath(hncDir), dpiUserMaxBytes)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("无法读取识别纠正记录，原件已保留: %w", err)
	}
	return decodeDPIUserRules(b)
}

func decodeDPIUserRules(b []byte) ([]dpiUserRule, error) {
	var f dpiUserRuleFile
	if json.Unmarshal(b, &f) != nil || f.Rules == nil || (f.Schema != 0 && f.Schema != 1) {
		return nil, fmt.Errorf("dpi_user_rules.json 格式或版本异常，原件已保留")
	}
	for i := range f.Rules {
		r := &f.Rules[i]
		switch r.Scope {
		case "", "all":
			r.Scope = ""
		case "device":
			r.MAC = strings.ToLower(r.MAC)
			if r.Kind != "ip" || !validMAC(r.MAC) || r.Port <= 0 || r.Port > 65535 || net.ParseIP(r.Value) == nil {
				return nil, fmt.Errorf("dpi_user_rules.json 第 %d 条设备规则缺少有效的地址、端口或设备，原件已保留", i+1)
			}
		default:
			return nil, fmt.Errorf("dpi_user_rules.json 第 %d 条规则的作用范围不受支持，原件已保留", i+1)
		}
	}
	return f.Rules, nil
}

// 仅供只读的限速与封锁推导。读取失败时本轮不添加额外目标。
func readDPIUserRules(hncDir string) []dpiUserRule {
	rules, _ := loadDPIUserRules(hncDir)
	return rules
}

func buildDPIUserRuleSet(rules []dpiUserRule) *dpiUserRuleSet {
	set := &dpiUserRuleSet{domain: map[string]*dpiUserRule{}, ip: map[string][]*dpiUserRule{}, ja4: map[string]*dpiUserRule{}}
	for i := range rules {
		r := &rules[i]
		if r.AppID == "" || r.Value == "" {
			continue
		}
		switch r.Kind {
		case "domain":
			set.domain[r.Value] = r
		case "ip":
			set.ip[r.Value] = append(set.ip[r.Value], r)
		case "ja4":
			set.ja4[r.Value] = r
		default:
			continue
		}
		set.n++
	}
	return set
}

// 按文件身份、时间和大小重载。临时读错时保留同目录的有效快照，下轮继续尝试。
func dpiUserRulesRefresh(hncDir string) {
	p := dpiUserRulesPath(hncDir)
	dpiUserRulesCache.mu.Lock()
	defer dpiUserRulesCache.mu.Unlock()
	st, err := os.Lstat(p)
	if err != nil && !os.IsNotExist(err) {
		return
	}
	if p == dpiUserRulesCache.path && sameStatusFile(st, dpiUserRulesCache.file) && dpiUserRulesCur.Load() != nil {
		return
	}
	rules, err := loadDPIUserRules(hncDir)
	if err != nil {
		if p != dpiUserRulesCache.path {
			dpiUserRulesCur.Store(nil)
		}
		return
	}
	dpiUserRulesCache.path, dpiUserRulesCache.file = p, st
	dpiUserRulesCur.Store(buildDPIUserRuleSet(rules))
}

// dpiUserRulesReset 测试用: 清掉全局规则集
func dpiUserRulesReset() {
	dpiUserRulesCache.mu.Lock()
	defer dpiUserRulesCache.mu.Unlock()
	dpiUserRulesCache.path, dpiUserRulesCache.file = "", nil
	dpiUserRulesCur.Store(nil)
}

// 在线查询每次用最新快照，历史评估可固定同一份规则集完成整批匹配。
// dpiUserMatchIP: port > 0 时端口专属规则与任意端口规则都算; port == 0 只看任意端口规则。
func dpiUserMatchIP(ip string, port int, now time.Time, client ...string) (ipApp, bool) {
	return dpiUserRulesCur.Load().matchIP(ip, port, now, client...)
}

func (set *dpiUserRuleSet) matchIP(ip string, port int, now time.Time, client ...string) (ipApp, bool) {
	if set == nil || set.n == 0 || len(set.ip) == 0 {
		return ipApp{}, false
	}
	ts := now.Unix()
	var any, exact *dpiUserRule
	for _, r := range set.ip[ip] {
		if !r.live(ts) {
			continue
		}
		if r.Scope != "" {
			if r.Scope == "device" && len(client) > 0 && r.MAC != "" && r.MAC == client[0] && r.Port != 0 && r.Port == port {
				return r.app(), true
			}
			continue
		}
		if r.Port != 0 && r.Port == port {
			exact = r
		}
		if r.Port == 0 && any == nil {
			any = r
		}
	}
	if exact != nil {
		return exact.app(), true
	}
	if any != nil {
		return any.app(), true
	}
	return ipApp{}, false
}

// dpiUserMatchName 后缀匹配(最长者胜)
func dpiUserMatchName(name string) (ipApp, bool) {
	return dpiUserRulesCur.Load().matchName(name)
}

func (set *dpiUserRuleSet) matchName(name string) (ipApp, bool) {
	if set == nil || len(set.domain) == 0 || name == "" {
		return ipApp{}, false
	}
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	for {
		if r, ok := set.domain[n]; ok {
			return r.app(), true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return ipApp{}, false
		}
		n = n[i+1:]
	}
}

func dpiUserMatchJA4(ja4 string) (*dpiUserRule, bool) {
	return dpiUserRulesCur.Load().matchJA4(ja4)
}

func (set *dpiUserRuleSet) matchJA4(ja4 string) (*dpiUserRule, bool) {
	if set == nil || len(set.ja4) == 0 || ja4 == "" {
		return nil, false
	}
	r, ok := set.ja4[ja4]
	return r, ok
}

// ─── 动作 ─────────────────────────────────────────────────────────────

var (
	dpiAppIDRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	dpiJA4RE   = regexp.MustCompile(`^[A-Za-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	// v5.27 T2: QUIC 传输参数指纹(src/dpid/output/qtp.go)
	fpQTPRE     = regexp.MustCompile(`^qtp1_[0-9a-f]{12}$`)
	dpiDomainRE = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
)

// 与 dpid output/ipname.go echPublicNames 同步: ECH 外层名不代表真实站点
var dpiECHPublicNames = map[string]bool{"cloudflare-ech.com": true, "crypto.cloudflare.com": true, "encryptedsni.com": true}

// dpiNameTooBroad: 形如 com.cn / co.uk 的公共后缀本身(后缀匹配会吞掉整个国家域)
func dpiNameTooBroad(name string) bool {
	parts := strings.Split(name, ".")
	if len(parts) != 2 || len(parts[1]) != 2 {
		return false
	}
	switch parts[0] {
	case "com", "net", "org", "gov", "edu", "co", "ac":
		return true
	}
	return false
}

func newDPIUserRuleID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "c" + hex.EncodeToString(b[:])
}

func writeDPIUserRules(hncDir string, rules []dpiUserRule) error {
	if rules == nil {
		rules = []dpiUserRule{}
	}
	b, err := rpMarshalBounded(dpiUserRuleFile{Schema: 1, Rules: rules}, dpiUserMaxBytes, true)
	if err != nil {
		return err
	}
	if err := discoverWriteAtomic(dpiUserRulesPath(hncDir), b); err != nil {
		return err
	}
	dpiUserRulesRefresh(hncDir)
	return nil
}

var dpiUserRulesWriteMu sync.Mutex

// 用完整名称复用已有手填应用。旧前端可能传入相同短 ID，不能据此合并不同名称。
func manualCorrectionID(requested, name string, rules []dpiUserRule) string {
	used := make(map[string]string)
	for _, r := range rules {
		if !strings.HasPrefix(r.AppID, "user:") {
			continue
		}
		if prev, ok := used[r.AppID]; ok && prev != r.AppName {
			used[r.AppID] = "" // 历史碰撞无法凭名称唯一反推归属
		} else {
			used[r.AppID] = r.AppName
		}
	}
	for _, r := range rules {
		if used[r.AppID] == name {
			return r.AppID
		}
	}
	if _, taken := used[requested]; requested != "" && !taken {
		return requested
	}
	sum := sha256.Sum256([]byte(name))
	base := "user:" + hex.EncodeToString(sum[:20])
	for id, n := base, 2; ; n++ {
		if _, taken := used[id]; !taken {
			return id
		}
		id = base + "_" + strconv.Itoa(n)
	}
}

func actionDPICorrect(s *server, p map[string]string) actionResp {
	now := time.Now()
	mac := strings.ToLower(strings.TrimSpace(p["mac"]))
	if mac != "" {
		if !validMAC(mac) {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
		}
		if isSimMAC(mac) {
			return actionResp{OK: false, Error: "bad params", Detail: "模拟设备的连接不能用来纠正识别"}
		}
	}
	appID := strings.TrimSpace(p["app_id"])
	if appID != "" && (!dpiAppIDRE.MatchString(appID) || strings.HasPrefix(appID, "_")) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid app_id"}
	}
	appName := strings.TrimSpace(p["app_name"])
	cat := strings.ToLower(strings.TrimSpace(p["category"]))
	if len([]rune(appName)) > 40 || len(cat) > 40 {
		return actionResp{OK: false, Error: "bad params", Detail: "app_name/category too long"}
	}
	if ca := loadAppCatalog(s.hncDir).apps[appID]; ca != nil {
		if appName == "" {
			appName = ca.Name
		}
		if cat == "" {
			cat = ca.Category
		}
	} else if appName == "" {
		return actionResp{OK: false, Error: "bad params", Detail: "unknown app_id (规则库里没有, 需同时给 app_name)"}
	}
	if appTier(cat) == tierHidden {
		return actionResp{OK: false, Error: "bad params", Detail: "不能纠正为广告/统计/CDN 类"}
	}
	kinds := map[string]bool{"domain": true, "ip": true, "ja4": true}
	if k := strings.TrimSpace(p["kinds"]); k != "" {
		kinds = map[string]bool{}
		for _, x := range strings.Split(k, ",") {
			kinds[strings.TrimSpace(x)] = true
		}
	}
	dstIP := ""
	if v := strings.TrimSpace(p["dst_ip"]); v != "" {
		ip := net.ParseIP(v)
		if ip == nil {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid dst_ip"}
		}
		dstIP = ip.String()
	}
	port := 0
	if v := strings.TrimSpace(p["dst_port"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 65535 {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid dst_port"}
		}
		port = n
	}
	scope := strings.TrimSpace(p["scope"])
	if scope != "" && scope != "all" && scope != "device" {
		return actionResp{Error: "bad params", Detail: "invalid scope"}
	}
	if scope == "device" {
		if mac == "" || port == 0 || dstIP == "" || !kinds["ip"] {
			return actionResp{Error: "bad params", Detail: "仅当前设备须指定设备、目标 IP 和端口"}
		}
		kinds = map[string]bool{"ip": true}
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p["name"])), ".")
	if name != "" && (!dpiDomainRE.MatchString(name) || len(name) > 253) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid name"}
	}
	ja4 := strings.TrimSpace(p["ja4"])
	if ja4 != "" && !dpiJA4RE.MatchString(ja4) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid ja4"}
	}
	var notes []string
	var key, session string
	if p["proto"] != "" || p["src_ip"] != "" || p["src_port"] != "" {
		proto := strings.ToLower(strings.TrimSpace(p["proto"]))
		src := net.ParseIP(strings.TrimSpace(p["src_ip"]))
		sport, err := strconv.Atoi(p["src_port"])
		if (proto != "tcp" && proto != "udp") || src == nil || err != nil || sport < 1 || sport > 65535 || dstIP == "" || port == 0 {
			return actionResp{Error: "bad params", Detail: "连接地址、端口或协议无效"}
		}
		key = (&ctEntry{Proto: proto, Src: src.String(), Sport: sport, Dst: dstIP, Dport: port}).key()
	}
	st := fpFor(s.hncDir)
	pageSession, fromPage := p["hotspot_session_ns"]
	if kinds["ja4"] && dstIP != "" && (ja4 == "" || key != "" || fromPage) {
		session = dpiSession(s.hncDir)
		bound := st.correctionJA4(session, key, mac, dstIP, port, now)
		if fromPage && pageSession != session || bound == "" || ja4 != "" && bound != ja4 {
			ja4 = ""
			notes = append(notes, "会话已变化或未找到唯一有效握手，未保存指纹规则")
		} else {
			ja4 = bound
		}
	}
	manual := appID == "" || strings.HasPrefix(appID, "user:")
	requested := appID
	if manual && ja4 != "" && kinds["ja4"] {
		// 指纹判定会取学习表锁，必须在配置写锁外完成。提交时重新核对应用标识。
		appID = manualCorrectionID(requested, appName, readDPIUserRules(s.hncDir))
	}
	var add []dpiUserRule
	base := dpiUserRule{AppID: appID, AppName: appName, Category: cat, MAC: mac, Created: now.Unix()}
	if name != "" && kinds["domain"] {
		_, sharedInfra := isSharedOrBlockedRuleDomain(s.hncDir, name)
		switch {
		case dpiECHPublicNames[name]:
			notes = append(notes, "域名是 ECH 外层名, 未保存域名规则")
		case dpiNameTooBroad(name):
			notes = append(notes, "域名过于宽泛(公共后缀), 未保存域名规则")
		case sharedInfra:
			notes = append(notes, "域名属于公共基础设施或共享黑名单, 未保存域名规则")
		default:
			r := base
			r.Kind, r.Value = "domain", name
			add = append(add, r)
		}
	}
	if dstIP != "" && kinds["ip"] {
		if isPrivateIP(dstIP) {
			notes = append(notes, "局域网地址不保存 IP 规则")
		} else {
			r := base
			r.Kind, r.Value, r.Port = "ip", dstIP, port
			if scope == "device" {
				r.Scope = scope
			}
			r.Expires = now.Add(dpiUserIPTTL).Unix()
			add = append(add, r)
		}
	}
	if ja4 != "" && kinds["ja4"] {
		if generic, why := st.ja4Generic(ja4, appID, now); generic {
			notes = append(notes, "指纹 "+ja4+" 被多个应用共用("+why+"), 未保存指纹规则")
		} else {
			r := base
			r.Kind, r.Value = "ja4", ja4
			add = append(add, r)
		}
	}
	if len(add) == 0 {
		d := "没有可保存的规则(需要 name / dst_ip / ja4 之一)"
		if len(notes) > 0 {
			d = strings.Join(notes, "; ")
		}
		return actionResp{OK: false, Error: "nothing to save", Detail: d}
	}

	dpiUserRulesWriteMu.Lock()
	defer dpiUserRulesWriteMu.Unlock()
	release, lockErr := acquireConfigWriteLock(s.hncDir)
	if lockErr != nil {
		return actionResp{Error: "config unavailable", Status: actionStatusFailed, Detail: lockErr.Error()}
	}
	defer release()
	cur, err := loadDPIUserRules(s.hncDir)
	if err != nil {
		return actionResp{Error: "read failed", Detail: err.Error()}
	}
	if manual {
		resolved := manualCorrectionID(requested, appName, cur)
		for i := range add {
			if add[i].Kind == "ja4" && resolved != appID {
				return actionResp{Error: "app changed", Detail: "手填应用标识已变化，请重新确认"}
			}
			add[i].AppID = resolved
		}
		appID = resolved
	}
	if session != "" && ja4 != "" && session != dpiSession(s.hncDir) {
		for i, r := range add {
			if r.Kind == "ja4" {
				add = append(add[:i], add[i+1:]...)
				notes = append(notes, "采集会话已变化，未保存指纹规则")
				break
			}
		}
		if len(add) == 0 {
			return actionResp{Error: "nothing to save", Detail: strings.Join(notes, "; ")}
		}
	}
	kept := make([]dpiUserRule, 0, len(cur)+len(add))
	ts := now.Unix()
	for _, r := range cur {
		if !r.live(ts) {
			continue
		}
		dup := false
		for _, a := range add {
			if r.Kind == a.Kind && r.Value == a.Value && r.Port == a.Port && r.Scope == a.Scope && (r.Scope != "device" || r.MAC == a.MAC) {
				dup = true // 同一对象重新纠正: 新的覆盖旧的
				break
			}
		}
		if !dup {
			kept = append(kept, r)
		}
	}
	perApp := 0
	for _, r := range kept {
		if r.AppID == appID {
			perApp++
		}
	}
	if perApp+len(add) > dpiUserMaxPerApp {
		return actionResp{OK: false, Error: "too many rules", Detail: fmt.Sprintf("该应用已有 %d 条纠正规则", perApp)}
	}
	// 旧记录可能来自校时前，时间戳比本次提交更晚。仅在旧记录中淘汰，保留整笔新增项。
	if room := dpiUserMaxRules - len(add); len(kept) > room {
		sort.SliceStable(kept, func(i, j int) bool { return kept[i].Created > kept[j].Created })
		notes = append(notes, fmt.Sprintf("达到上限，已替换 %d 条旧规则", len(kept)-room))
		kept = kept[:room]
	}
	for i := range add {
		add[i].ID = newDPIUserRuleID()
	}
	next := append(kept, add...)
	if err := writeDPIUserRules(s.hncDir, next); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	// 指纹学习先锁内存再拿配置锁，刷新时不能反向持锁。
	release()
	note := refreshCorrectedFP(s.hncDir, cur, next)
	var saved []string
	for _, a := range add {
		switch a.Kind {
		case "domain":
			saved = append(saved, "域名 "+a.Value)
		case "ip":
			v := "IP " + a.Value
			if a.Port > 0 {
				v += ":" + strconv.Itoa(a.Port)
			}
			if a.Scope == "device" {
				saved = append(saved, v+"(7 天，仅 "+a.MAC+")")
			} else {
				saved = append(saved, v+"(7 天，所有设备)")
			}
		case "ja4":
			saved = append(saved, "指纹 "+a.Value)
		}
	}
	d := "已保存: " + strings.Join(saved, ", ")
	if len(notes) > 0 {
		d += "; " + strings.Join(notes, "; ")
	}
	return savedFPChange(d, note)
}

// dpiUserRulesView 给 UI 的列表(按创建时间倒序, 已过期不列)
func dpiUserRulesView(hncDir string, now time.Time) ([]map[string]interface{}, error) {
	rules, err := loadDPIUserRules(hncDir)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Created > rules[j].Created })
	out := make([]map[string]interface{}, 0, len(rules))
	for _, r := range rules {
		if !r.live(now.Unix()) {
			continue
		}
		m := map[string]interface{}{"id": r.ID, "kind": r.Kind, "value": r.Value, "app_id": r.AppID,
			"app_name": r.app().Name, "category": r.Category, "created": r.Created}
		if r.Port > 0 {
			m["port"] = r.Port
		}
		if r.Expires > 0 {
			m["expires"] = r.Expires
		}
		if r.MAC != "" {
			m["mac"] = r.MAC
		}
		if r.Scope != "" {
			m["scope"] = r.Scope
		}
		out = append(out, m)
	}
	return out, nil
}

func actionDPICorrectList(s *server) actionResp {
	rules, err := dpiUserRulesView(s.hncDir, time.Now())
	if err != nil {
		return actionResp{Error: "read failed", Detail: err.Error()}
	}
	b, _ := json.Marshal(rules)
	return actionResp{OK: true, Detail: string(b)}
}

func actionDPICorrectDel(s *server, p map[string]string) actionResp {
	id := strings.TrimSpace(p["id"])
	all := p["all"] == "true"
	if id == "" && !all {
		return actionResp{OK: false, Error: "bad params", Detail: "id or all=true required"}
	}
	dpiUserRulesWriteMu.Lock()
	defer dpiUserRulesWriteMu.Unlock()
	release, lockErr := acquireConfigWriteLock(s.hncDir)
	if lockErr != nil {
		return actionResp{Error: "config unavailable", Status: actionStatusFailed, Detail: lockErr.Error()}
	}
	defer release()
	cur, err := loadDPIUserRules(s.hncDir)
	if err != nil {
		return actionResp{Error: "read failed", Detail: err.Error()}
	}
	kept := make([]dpiUserRule, 0, len(cur))
	found := false
	for _, r := range cur {
		if all || r.ID == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	if !found {
		return actionResp{OK: false, Error: "not found", Detail: "rule not found"}
	}
	if err := writeDPIUserRules(s.hncDir, kept); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	release()
	return savedFPChange("", refreshCorrectedFP(s.hncDir, cur, kept))
}
