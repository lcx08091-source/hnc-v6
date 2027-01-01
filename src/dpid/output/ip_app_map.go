// Package output - ip_app_map.go: writes a ((remote_ip, client) → app_id) mapping
// derived from the live classifier hits, for downstream consumption by
// the apply_app_limits.sh shell tool that maintains per-(mac, app)
// iptables MARK + tc class rules.
//
// Data shape (run/ip_app_map.json):
//
//   {
//     "generated_ts": 1700000000,
//     "entries": [
//       {"ip": "1.2.3.4", "app_id": "douyin", "name": "抖音", "last_seen": 1699999990},
//       ...
//     ]
//   }
//
// Update cadence: written every 30 seconds by the IPAppMapFlusher goroutine
// in main.go. Entries older than 5 minutes are pruned — by then the IP
// likely belongs to a different CDN tenant and re-marking would mislead.
//
// 对同一 IP 的互斥应用证据保留最近一次观察，但在冲突过期前不下发。
// 推断、SDK、私网、共享地址均不可作为已验证的应用限速目标。

package output

import (
	"container/list"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Default output path. main.go can override via SetIPAppMapPath.
	defaultIPAppMapPath = "/data/local/hnc/run/ip_app_map.json"

	// Entries older than this on flush are dropped. 5 min matches the
	// shell sync cadence: longer windows risk stale mis-mapping.
	ipAppMapMaxAge = 5 * time.Minute

	// Cap on entries written. Above this the file becomes a perf concern
	// for the shell readers; we drop the oldest.
	ipAppMapMaxEntries = 2000
)

type IPAppObs struct {
	// AppID 是挂靠后的归属，RuleID 记录实际命中的原始规则。
	RuleID   string `json:"rule_id,omitempty"`
	RuleSeq  uint64 `json:"rule_seq,omitempty"`
	input    addressMatch
	IP       string `json:"ip"`
	AppID    string `json:"app_id"`
	Name     string `json:"name,omitempty"`
	LastSeen int64  `json:"last_seen"`
	Src      string `json:"src,omitempty"` // "flow", "tls", "dns"
	// v5.14: 规则分类。下游(httpd「正在用」、apply_app_limits)据此区分真应用与
	// 广告/统计 SDK/CDN 等共用基础设施。
	Category       string `json:"category,omitempty"`
	Client         string `json:"client,omitempty"`
	Ambiguous      bool   `json:"ambiguous,omitempty"`
	Inferred       bool   `json:"inferred,omitempty"`
	ambiguousUntil int64
	element        *list.Element
}

type ipAppMapFile struct {
	RulesSeq    uint64     `json:"rules_seq,omitempty"`
	GeneratedTs int64      `json:"generated_ts"`
	Suppressed  int        `json:"suppressed,omitempty"`
	Entries     []IPAppObs `json:"entries"`
}

// IPAppMap is a thread-safe in-memory store updated on the hot path
// (every classified flow) and flushed periodically.
type IPAppMap struct {
	rulesSeq   uint64 // 上次成功发布的代次，受 flushMu 保护
	names      *IPNameTable
	flushMu    sync.Mutex
	recent     list.List
	wroteEmpty bool
	mu         sync.Mutex
	entries    map[ipAppAddress]*IPAppObs // 每个热点会话内，远端地址和客户端共同确定归属
	path       string

	published, flat sessionSnapshot
}

func NewIPAppMap() *IPAppMap {
	return &IPAppMap{
		entries: map[ipAppAddress]*IPAppObs{},
		path:    defaultIPAppMapPath,
	}
}

func (m *IPAppMap) SetPath(p string) {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	m.mu.Lock()
	m.path = p
	m.wroteEmpty = false
	m.mu.Unlock()
}

// 无归属的旧观察只供诊断。直接比较两个字段，避免每包拼接 IPv6 地址和客户端。
type ipAppAddress struct {
	ip, client string
}

func ipAppKey(ip, client string) ipAppAddress {
	return ipAppAddress{ip, client}
}

func (m *IPAppMap) removeLocked(e *IPAppObs) {
	delete(m.entries, ipAppKey(e.IP, e.Client))
	if e.element != nil {
		m.recent.Remove(e.element)
	}
}

// Record 只更新内存。有限的 LRU 在写入时就执行上限，不能等 30/120 秒落盘时再截断。
func (m *IPAppMap) Record(ip, appID, name, category string, now int64, src string, client ...string) {
	m.record(ip, appID, name, category, now, src, firstScope(client), nil, addressMatch{})
}

func (m *IPAppMap) recordMatched(ip string, r l3Rule, now int64, src, owner string, input addressMatch) {
	m.record(ip, r.ID, r.Name, r.Category, now, src, owner, &r, input)
}

func (m *IPAppMap) record(ip, appID, name, category string, now int64, src, owner string, r *l3Rule, input addressMatch) {
	addr := net.ParseIP(ip)
	if addr == nil || !addr.IsGlobalUnicast() || addr.IsPrivate() || isFakeIP(addr) ||
		appID == "" || len(appID) > 64 || strings.ContainsAny(appID, " \t\r\n") || now <= 0 {
		return
	}
	if strings.Contains(ip, ":") {
		ip = addr.String()
	}
	inferred := r != nil && !r.addressEligible() || src == "causal_burst" || src == "splt" || src == "udp_sig" || src == "ech_dns" || src == "fingerprint"
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ipAppKey(ip, owner)
	e := m.entries[key]
	if r != nil {
		// 旧读者完成分类后，规则可能已换代。不能覆盖新观察或给旧归属续命。
		if live := systemRules.current.Load(); live != nil {
			if live.seq != r.rulesSeq {
				return
			}
			// 换代后的第一条数据可能只是弱反查。先重算原候选，才能保留
			// 仍然有效的握手及原来的观察时间。
			if e != nil && !e.refreshRule(live.loadedRules) {
				m.removeLocked(e)
				e = nil
			}
		}
	}
	if e == nil {
		if len(m.entries) >= ipAppMapMaxEntries {
			if old := m.recent.Back(); old != nil {
				m.removeLocked(old.Value.(*IPAppObs))
			}
		}
		e = &IPAppObs{IP: ip, Client: owner}
		e.element = m.recent.PushFront(e)
		m.entries[key] = e
	} else {
		if e.LastSeen > now {
			return
		}
		age := now - e.LastSeen
		if age < ipAppMapMaxAgeSec {
			// 低置信度观察不得覆盖有效规则，或反过来给旧判断续期。
			if inferred && !e.Inferred {
				return
			}
			if e.AppID != appID && !e.Inferred && !inferred && AppTier(e.Category) == TierApp {
				e.ambiguousUntil = e.LastSeen + ipAppMapMaxAgeSec
				if AppTier(category) != TierApp && age < ipAppKeepRealSec {
					e.Ambiguous = true
					return
				}
			}
		}
		m.recent.MoveToFront(e.element)
	}
	e.AppID, e.Name, e.Category, e.LastSeen, e.Src = appID, name, category, now, src
	e.Ambiguous, e.Inferred = now < e.ambiguousUntil, inferred
	e.RuleID, e.RuleSeq, e.input = "", 0, input
	if r != nil {
		e.setOrigin(*r)
	}
	m.wroteEmpty = false
}

const ipAppMapMaxAgeSec = int64(ipAppMapMaxAge / time.Second)

const ipAppKeepRealSec = 120

// 应用分级(v5.14)。httpd 直接引用这里(v5.33 前 httpd 有一份照抄的副本)。
const (
	TierApp    = 0 // 用户能感知的应用: 视频/社交/游戏/购物…
	TierSystem = 1 // 系统/ROM 服务: 没有真应用时才显示
	TierHidden = 2 // 广告/统计 SDK、CDN、云厂商、基础设施: 不当成"在用的应用"
)

// AppTier 按规则 category 给出分级。
func AppTier(category string) int {
	c := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(category)), "-", "_")
	switch c {
	case "ads", "ad_sdk", "infrastructure", "third_party_telemetry", "system_telemetry_baseline",
		"cloud", "cdn", "behavior_marker", "meta_warning", "p2p_unknown", "third_party_financial",
		"system_chipset":
		return TierHidden
	case "system":
		return TierSystem
	}
	if strings.HasPrefix(c, "sdk") {
		return TierHidden
	}
	if strings.HasPrefix(c, "system_") {
		return TierSystem
	}
	return TierApp
}

// Flush writes the current map to disk atomically. Prunes stale entries
// and caps total size. Writes both the JSON file (for tools / future use)
// and a flat plain-text file (ip<tab>app_id<tab>mac, one per line) that shell
// scripts can read without a JSON parser — Android base doesn't ship jq.
func (m *IPAppMap) Flush(now time.Time) error {
	m.mu.Lock()
	names := m.names
	m.mu.Unlock()
	if names != nil {
		return m.flushLinked(names, now, true)
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	return m.flushLocked(now)
}

func (m *IPAppMap) flushLocked(now time.Time) error {
	return m.flushForRules(now, loadL3Rules())
}

func (m *IPAppMap) flushForRules(now time.Time, rules loadedRules) error {
	m.mu.Lock()
	if len(m.entries) == 0 && m.wroteEmpty && m.rulesSeq == rules.seq {
		m.mu.Unlock()
		return nil
	}
	n := now.Unix()
	out := make([]IPAppObs, 0, len(m.entries))
	for _, e := range m.entries {
		if e.LastSeen < n-ipAppMapMaxAgeSec || e.LastSeen > n+5 || !e.refreshRule(rules) {
			m.removeLocked(e)
			continue
		}
		e.Ambiguous = n < e.ambiguousUntil
		out = append(out, *e)
	}
	path, names := m.path, m.names
	m.mu.Unlock()
	if names != nil {
		names.mu.Lock()
		for i := range out {
			if el := names.m[out[i].IP]; el != nil {
				it := el.Value.(*ipNameItem)
				if it.expire > n && it.e.Ambiguous {
					out[i].Ambiguous = true
				}
			}
		}
		names.mu.Unlock()
	}
	// 旧版消费方不认识 inferred/ambiguous 标记，不向地址级规则导出此类记录。
	snapshotSize := len(out)
	trusted := out[:0]
	for _, entry := range out {
		if !entry.Inferred && !entry.Ambiguous {
			trusted = append(trusted, entry)
		}
	}
	out = trusted
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen == out[j].LastSeen {
			if out[i].IP == out[j].IP {
				return out[i].Client < out[j].Client
			}
			return out[i].IP < out[j].IP
		}
		return out[i].LastSeen > out[j].LastSeen
	})

	f := ipAppMapFile{
		RulesSeq:    rules.seq,
		GeneratedTs: now.Unix(),
		Suppressed:  snapshotSize - len(out),
		Entries:     out,
	}
	b, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := m.published.publish(path, b, len(out) != 0); err != nil {
		return err
	}

	// Flat companion file (ip app_id mac, one per line). Used by
	// apply_app_limits.sh — no JSON parser dependency.
	// Path: same dir, ".flat" replacing ".json" suffix
	// (e.g. /run/ip_app_map.json -> /run/ip_app_map.flat).
	var flat []byte
	for _, e := range out {
		if AppTier(e.Category) != TierApp || strings.HasPrefix(e.AppID, "_") {
			continue
		}
		// 旧两列全局 IP 无法证明设备归属。未知地址、本机与模拟记录只供诊断。
		mac := normalizeMAC(e.Client)
		if mac == "" || strings.HasPrefix(mac, "02:5e:00:") {
			continue
		}
		flat = append(flat, e.IP+"\t"+e.AppID+"\t"+mac+"\n"...)
	}
	if err := m.flat.publish(appFlatPath(path), flat, len(flat) != 0); err != nil {
		return fmt.Errorf("写入应用限速地址失败: %w", err)
	}
	m.rulesSeq = rules.seq
	if snapshotSize == 0 {
		m.mu.Lock()
		m.wroteEmpty = len(m.entries) == 0 && m.path == path
		m.mu.Unlock()
	}
	return nil
}

func appFlatPath(path string) string {
	if len(path) > 5 {
		path = strings.TrimSuffix(path, ".json")
	}
	return path + ".flat"
}

// Size returns the current map cardinality. Used for stats.
func (m *IPAppMap) Size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}
