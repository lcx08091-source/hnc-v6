// encdns.go — v5.21 加密 DNS 策略(执行见 bin/encdns_sync.sh)
//
//   data/encdns.json: {"policy":"off|dot|strict","devices":{"<mac>":"off|dot|strict"},"ts":N}
//
//   动作 encdns_set {policy, scope?, mac?}
//     scope=global(默认; 带 mac 时默认 device): policy ∈ off|dot|strict
//     scope=device: mac 必填; policy ∈ off|dot|strict|inherit(inherit = 删掉覆盖, 跟随全局)
//     写文件后同步跑 encdns_sync.sh, detail 为脚本最后一行(ENCDNS=...)
//
//   GET /api/encdns →
//     {ok, policy, devices:{mac:policy}, policies:[...], string_layer: available|unavailable|unknown,
//      counters:{chain,v6,dot:{pkts,bytes},doh_ip:{..},doh_sni:{..},doh_dns:{..},total_pkts,total_bytes,v4_pkts,v6_pkts} | null,
//      counters_error?, dpid:{dns_seen,dot_attempts,dot_flows,doh_suspect,...} | null, tradeoff, updated_at}
//     counters 来自 iptables 规则计数。相同规则复核不清零，重建规则后可能重新计数。
//     包数包含重传，不能当成独立请求数。读回失败时返回 null 和 counters_error。
//
// 取舍: dot/strict 下, 「私人 DNS = 指定主机名」(严格模式)的设备不会回落明文 DNS,
// 会整体无法解析(= 断网)。这台设备单独设 off, 或让用户把私人 DNS 改回「自动」。

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const encdnsTradeoff = "拦截加密 DNS 后, Android「私人 DNS=自动」、浏览器「安全 DNS=自动」会回落到明文 DNS, 热点能看到每次解析, 应用识别与域名封锁更准。" +
	"代价: 把「私人 DNS」设成「指定主机名」(严格模式)的设备不会回落, 会完全无法解析域名(相当于断网) —— 请让它改回「自动」, 或单独给这台设备设为「关闭」。" +
	"strict 另外拦截公共 DoH 服务器(dns.google、cloudflare-dns.com、dns.alidns.com、doh.pub 等), 少数自带 DoH 且不回落的 App 可能无法联网。"

const encdnsMaxDevices = 64

var encdnsPolicies = []string{"off", "dot", "strict"}

type encdnsConf struct {
	Policy  string            `json:"policy"`
	Devices map[string]string `json:"devices"`
	Ts      int64             `json:"ts,omitempty"`
}

// chain 只报告实际拦截跳转，设备例外全部为 RETURN 时仍属无拦截。
func (c encdnsConf) intercepts() bool {
	if c.Policy != "off" {
		return true
	}
	for _, mode := range c.Devices {
		if mode != "off" {
			return true
		}
	}
	return false
}

var encdnsMu sync.Mutex

func encdnsPath(hncDir string) string { return filepath.Join(hncDir, "data", "encdns.json") }

func validEncdnsPolicy(p string) bool { return p == "off" || p == "dot" || p == "strict" }

func decodeEncdns(b []byte) (encdnsConf, error) {
	c := encdnsConf{Policy: "off", Devices: map[string]string{}}
	if b == nil {
		return c, nil
	}
	var raw encdnsConf
	if json.Unmarshal(b, &raw) != nil || !validEncdnsPolicy(raw.Policy) || len(raw.Devices) > encdnsMaxDevices {
		return c, errors.New("加密 DNS 策略损坏")
	}
	for k, v := range raw.Devices {
		mac := strings.ToLower(k)
		if !validMAC(mac) || isSimMAC(mac) || mac == allHotspotMAC || !validEncdnsPolicy(v) || c.Devices[mac] != "" {
			return encdnsConf{Policy: "off", Devices: map[string]string{}}, errors.New("加密 DNS 设备策略损坏")
		}
		c.Devices[mac] = v
	}
	c.Policy, c.Ts = raw.Policy, raw.Ts
	return c, nil
}

func readEncdns(dir string, prev filterSync) (encdnsConf, []byte, error) {
	b, err := filterConfigBytes(dir, encdnsPath(dir), prev.HadConfig)
	if err != nil {
		return encdnsConf{Policy: "off", Devices: map[string]string{}}, nil, err
	}
	c, err := decodeEncdns(b)
	return c, b, err
}

func (s *server) readEncdns(prev filterSync) (encdnsConf, []byte, error) {
	prev.HadConfig = prev.HadConfig || s.filterSeen.Load()&seenEncdns != 0
	c, raw, err := readEncdns(s.hncDir, prev)
	if raw != nil {
		s.filterSeen.Or(seenEncdns)
	}
	return c, raw, err
}

func loadEncdns(dir string) encdnsConf {
	// 兼容只读旧调用者。写入与规则应用一律使用能区分读取失败的 readEncdns。
	c, _, _ := readEncdns(dir, lastFilterSync(dir, encSyncFile))
	return c
}

func encdnsTarget(dir string, c encdnsConf, b []byte) string {
	iface := ""
	if c.Policy != "off" {
		iface = readHotspotIfaceName(dir)
	}
	return filterDigest(b, []byte(iface))
}

func actionEncdnsSet(s *server, p map[string]string) actionResp {
	policy := strings.ToLower(strings.TrimSpace(p["policy"]))
	mac := strings.ToLower(strings.TrimSpace(p["mac"]))
	scope := strings.ToLower(strings.TrimSpace(p["scope"]))
	if scope == "" {
		scope = "global"
		if mac != "" {
			scope = "device"
		}
	}
	switch scope {
	case "global":
		if !validEncdnsPolicy(policy) {
			return filterRejected("bad params", "policy must be off|dot|strict")
		}
	case "device":
		if !validMAC(mac) || mac == allHotspotMAC || isSimMAC(mac) {
			return filterRejected("bad params", "invalid mac")
		}
		if !validEncdnsPolicy(policy) && policy != "" && policy != "inherit" {
			return filterRejected("bad params", "policy must be off|dot|strict|inherit")
		}
	default:
		return filterRejected("bad params", "scope must be global|device")
	}
	encdnsMu.Lock()
	defer encdnsMu.Unlock()
	dir := s.hncDir
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return filterRejected("write failed", err.Error())
	}
	prev := lastFilterSync(dir, encSyncFile)
	c, old, err := s.readEncdns(prev)
	if err != nil {
		unlock()
		return filterRejected("read failed", err.Error())
	}
	var changed bool
	switch {
	case scope == "global":
		changed = c.Policy != policy
		c.Policy = policy
	case policy == "inherit" || policy == "":
		_, changed = c.Devices[mac]
		delete(c.Devices, mac)
	default:
		if _, ok := c.Devices[mac]; !ok && len(c.Devices) >= encdnsMaxDevices {
			unlock()
			return filterRejected("too many", "按设备覆盖已达上限 64")
		}
		changed = c.Devices[mac] != policy
		c.Devices[mac] = policy
	}
	data := old
	if changed || data == nil {
		c.Ts = time.Now().Unix()
		data, err = json.Marshal(c)
		if err == nil {
			err = commitFilterConfig(dir, encdnsPath(dir), old, data)
		}
	}
	unlock()
	if err != nil {
		return filterRejected("write failed", err.Error())
	}
	if !changed && prev.State == actionStepVerified && prev.Target == encdnsTarget(dir, c, data) && s.filterSeen.Load()&encdnsOutOfSync == 0 {
		// 只有本代同一目标已读回才允许幂等快返，避免清掉已累计的计数器。
		return actionResp{OK: true, Status: actionStatusApplied, Detail: "no change"}.withStep("config", actionStepVerified).withStep("firewall", actionStepSkipped)
	}
	s.filterSeen.Or(seenEncdns)
	return s.applyEncdnsLocked(c, data, prev)
}

func (s *server) applyEncdnsLocked(c encdnsConf, data []byte, prev filterSync) actionResp {
	dir := s.hncDir
	target := encdnsTarget(dir, c, data)
	rec := filterSync{HadConfig: true, Target: target, State: actionStepUnknown, Attempts: 1}
	if prev.Target == target {
		rec.Attempts = min(8, max(0, prev.Attempts)+1)
	}
	if err := rec.store(dir, encSyncFile); err != nil {
		return filterResult("sync record failed", 1, err.Error(), false, false).withStep("firewall", actionStepSkipped)
	}
	encdnsCountersInvalidate()
	rc, out := runBin(dir, "encdns_sync.sh")
	encdnsCountersInvalidate()
	current, err := filterConfigBytes(dir, encdnsPath(dir), true)
	if err != nil || !bytes.Equal(current, data) {
		return filterReadbackFailed("加密 DNS 设置在同步期间发生变化", true)
	}
	s.refreshDNSTKBlocklist(time.Now())
	f := parseFilterReceipt(out, "ENCDNS")
	pending := f["global"] == "pending" && c.Policy != "off"
	valid := len(f) == 1 && rc == 0 && f["ENCDNS"] == "off" && c.Policy == "off" && len(c.Devices) == 0
	if c.Policy != "off" || len(c.Devices) > 0 {
		// 非空链至少具备 TCP、UDP 两条 853 拦截规则。旧脚本在等待热点时可能尚未建链。
		n := f.number("rules")
		valid = len(f) == 5 && f["ENCDNS"] == "on" && (f["global"] == c.Policy || pending) &&
			f.number("devices") == len(c.Devices) && (n >= 2 || pending && n == 0 && len(c.Devices) == 0) &&
			(f["string_layer"] == "0" || f["string_layer"] == "1")
	}
	if target != encdnsTarget(dir, c, current) {
		valid = false
	}
	result := filterResult("encdns sync failed", rc, out, valid, pending)
	if valid && (rc == 0 || rc == 8) {
		s.filterSeen.And(^encdnsOutOfSync)
		triggerOffloadGuardApplyAsync(dir)
	}
	return rec.finish(dir, encSyncFile, result)
}

// 既有开机重放仍归守护进程管理，已确认的动作在网卡更替或主链丢失后需要重新执行。
func (s *server) retryEncdns(now time.Time) {
	if !encdnsMu.TryLock() {
		return
	}
	defer encdnsMu.Unlock()
	prev := lastFilterSync(s.hncDir, encSyncFile)
	if !prev.HadConfig {
		return
	}
	c, data, err := s.readEncdns(prev)
	if err != nil || (prev.Target == encdnsTarget(s.hncDir, c, data) &&
		(prev.cooling(now) || prev.State == actionStepVerified && s.filterSeen.Load()&encdnsOutOfSync == 0)) {
		return
	}
	s.applyEncdnsLocked(c, data, prev)
}

// ─── 计数(iptables -nvxL, 2 秒缓存)──────────────────────────────────

var encdnsCnt struct {
	mu         sync.Mutex
	dir        string
	at         time.Time
	v          map[string]interface{}
	err        string
	refreshing bool
	waitCh     chan struct{}
	gen        uint64
}

func encdnsCountersInvalidate() {
	encdnsCnt.mu.Lock()
	encdnsCnt.at = time.Time{}
	encdnsCnt.gen++
	encdnsCnt.mu.Unlock()
}

func (s *server) encdnsCounters(req context.Context) (map[string]interface{}, string) {
	parent, done := httpCommands.acquire()
	defer done()
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	stop := context.AfterFunc(req, cancel)
	defer stop()
	for {
		if req.Err() != nil || ctx.Err() != nil {
			return nil, "加密 DNS 计数请求已取消或超时"
		}
		encdnsCnt.mu.Lock()
		if encdnsCnt.dir == s.hncDir && !encdnsCnt.at.IsZero() && time.Since(encdnsCnt.at) < 2*time.Second {
			v, errStr := encdnsCnt.v, encdnsCnt.err
			encdnsCnt.mu.Unlock()
			return v, errStr
		}
		if encdnsCnt.refreshing {
			wait := encdnsCnt.waitCh
			encdnsCnt.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
			}
			continue
		}
		encdnsCnt.refreshing = true
		wait := make(chan struct{})
		encdnsCnt.waitCh = wait
		startGen := encdnsCnt.gen
		encdnsCnt.mu.Unlock()

		var (
			m      map[string]interface{}
			errStr string
		)
		func() {
			defer func() {
				encdnsCnt.mu.Lock()
				if encdnsCnt.gen == startGen && req.Err() == nil {
					encdnsCnt.dir = s.hncDir
					encdnsCnt.at = time.Now()
					encdnsCnt.v = m
					encdnsCnt.err = errStr
				} else if encdnsCnt.gen != startGen {
					m, errStr = nil, "加密 DNS 策略正在变更，请稍后刷新"
				}
				encdnsCnt.refreshing = false
				close(wait)
				encdnsCnt.mu.Unlock()
			}()
			rc, out := runBinContext(ctx, s.hncDir, "encdns_sync.sh", "--counters")
			line := lastLine(strings.TrimSpace(out))
			if rc != 0 {
				if ctx.Err() != nil {
					errStr = "加密 DNS 计数请求已取消或超时"
					return
				}
				errStr = line
				if errStr == "" {
					errStr = "读取加密 DNS 计数失败"
				}
				return
			}
			if err := json.Unmarshal([]byte(line), &m); err != nil || !validEncdnsCounters(m) {
				m = nil
				errStr = "bad counters output"
			}
		}()
		return m, errStr
	}
}

// 仅有空对象、空值或负数不能作为零流量证据。
func validEncdnsCounters(m map[string]any) bool {
	if _, ok := m["chain"].(bool); !ok {
		return false
	}
	for _, k := range []string{"total_pkts", "total_bytes"} {
		v, ok := m[k].(float64)
		if !ok || v < 0 || v >= 1<<64 || v != float64(uint64(v)) {
			return false
		}
	}
	return true
}

// encdnsStringLayer xt_string 能力(strict 的 SNI/DNS 名字层): available | unavailable | unknown
func encdnsStringLayer(hncDir string) string {
	b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "encdns_caps.json"), 16<<10)
	if os.IsNotExist(err) {
		return connBlockDNSLayer(hncDir) // 同一个内核能力, conn_blocks 探测过也算数
	}
	if err != nil {
		return "unknown"
	}
	var c struct {
		L *bool `json:"string_layer"`
	}
	if json.Unmarshal(b, &c) != nil || c.L == nil {
		return "unknown"
	}
	if *c.L {
		return "available"
	}
	return "unavailable"
}

// dpid 在 dpi_state.json 里的 encdns 计数(被动观测, 与策略无关)
func (s *server) encdnsDpid() interface{} {
	raw, err := s.jsonCache.read(filepath.Join(s.hncDir, "run", "dpi_state.json"))
	if err != nil {
		return nil
	}
	root, _ := raw.(map[string]interface{})
	if v, ok := root["encdns"].(map[string]interface{}); ok {
		return v
	}
	return nil
}

// GET /api/encdns
func (s *server) apiEncdns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"error": "method not allowed"})
		return
	}
	prev := lastFilterSync(s.hncDir, encSyncFile)
	c, data, err := s.readEncdns(prev)
	if err != nil {
		configReadUnavailable(w, "加密 DNS 策略")
		return
	}
	pending := data != nil && (prev.State != actionStepVerified || prev.Target != encdnsTarget(s.hncDir, c, data) || s.filterSeen.Load()&encdnsOutOfSync != 0)
	macs := make([]string, 0, len(c.Devices))
	for m := range c.Devices {
		macs = append(macs, m)
	}
	sort.Strings(macs)
	devs := make([]map[string]string, 0, len(macs))
	for _, m := range macs {
		devs = append(devs, map[string]string{"mac": m, "policy": c.Devices[m]})
	}
	resp := map[string]interface{}{
		"ok": true, "sync_pending": pending, "policy": c.Policy, "devices": c.Devices, "device_list": devs,
		"policies": encdnsPolicies, "string_layer": encdnsStringLayer(s.hncDir),
		"tradeoff": encdnsTradeoff, "updated_at": c.Ts, "dpid": s.encdnsDpid(),
	}
	cnt, errStr := s.encdnsCounters(r.Context())
	// 只在本次回执和同代主链读回明确矛盾时记录失配。读路径无写盘/下发副作用。
	if chain, known := cnt["chain"].(bool); known && !pending && data != nil && chain != c.intercepts() {
		if current := lastFilterSync(s.hncDir, encSyncFile); current.State == actionStepVerified && current.Target == prev.Target {
			s.filterSeen.Or(encdnsOutOfSync)
			resp["sync_pending"] = true
		}
	}
	resp["counters"] = cnt
	if errStr != "" {
		resp["counters_error"] = errStr
	}
	writeJSON(w, http.StatusOK, resp)
}
