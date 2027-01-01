// api_self.go — v5.5 self-capture endpoints.
//
//   GET    /api/self                    self block from dpi_state.json (shortcut)
//   POST   /api/self/toggle             body {enabled:bool} → touch/rm flag file
//   GET    /api/self/ifaces             enumerate eligible self interfaces (preview)
//   GET    /api/self/attrib             today's self_attrib.YYYYMMDD.jsonl (last N rows)
//
// The toggle endpoint flips /data/local/hnc/run/self_capture.enabled.
// dpid checks this flag on every 5s sampler tick, so the change takes
// effect within 5s without dpid restart.
//
// All endpoints use the standard middleware chain (auth + rate limit);
// /api/self/toggle requires write permissions.

package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/output"
)

func (s *server) selfFlagPath() string {
	return filepath.Join(s.hncDir, "run", "self_capture.enabled")
}

// v5.6.0-rc6: separate flag from self_capture.enabled — auto-expand
// writes rule files, different risk profile from read-only sampling.
func (s *server) autoExpandFlagPath() string {
	return filepath.Join(s.hncDir, "run", "auto_expand.enabled")
}

// v5.7.0-rc2: gates brand-new-apex auto-promotion (走法2). When absent,
// dpid runs the candidate accumulator in shadow mode (stats only, no rule
// writes); manual "一键 promote" still works via candidate_decisions.json.
func (s *server) autoPromoteFlagPath() string {
	return filepath.Join(s.hncDir, "run", "auto_promote.enabled")
}

// apiSelf returns just the `self` block from dpi_state.json. Cheaper
// than the full /api/dpi_state for WebUI tabs that only need self.
func (s *server) apiSelf(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	res := map[string]any{
		"available":            false,
		"enabled":              output.ControlFlagEnabled(s.selfFlagPath()),
		"auto_expand_enabled":  output.ControlFlagEnabled(s.autoExpandFlagPath()),
		"auto_promote_enabled": output.ControlFlagEnabled(s.autoPromoteFlagPath()),
	}
	b, err := readDPIRulesFile(filepath.Join(s.hncDir, "run", "dpi_state.json"), 8<<20)
	var state struct {
		GeneratedAt int64          `json:"generated_at"`
		Self        map[string]any `json:"self"`
	}
	switch {
	case err != nil:
		res["error"] = err.Error()
	case json.Unmarshal(b, &state) != nil || state.Self == nil:
		res["error"] = "本机采集状态尚未生成"
	case !currentSelfSample(state.GeneratedAt, now):
		res["error"] = "本机采集状态已过期"
	default:
		observed, _ := toInt64(state.Self["observed_at"])
		if observed != 0 && !currentSelfSample(observed, now) {
			res["error"] = "本机采集样本已过期"
		} else {
			res["available"] = true
			res["self"] = state.Self
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// 所有开关先完整校验再进入同一策略事务。无效请求不读取、不写入策略和运行授权。
func studioToggleValue(w http.ResponseWriter, r *http.Request) (bool, bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST only"})
		return false, false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	invalid := func() (bool, bool) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "expected one enabled boolean"})
		return false, false
	}
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return invalid()
	}
	var enabled *bool
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return invalid()
		}
		if key == "enabled" {
			if enabled != nil || d.Decode(&enabled) != nil || enabled == nil {
				return invalid()
			}
		} else {
			var ignored json.RawMessage
			if d.Decode(&ignored) != nil {
				return invalid()
			}
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || enabled == nil || d.Decode(new(any)) != io.EOF {
		return invalid()
	}
	return *enabled, true
}

func (s *server) studioToggle(w http.ResponseWriter, r *http.Request, kind string) {
	enabled, ok := studioToggleValue(w, r)
	if !ok {
		return
	}
	result, err := changeStudioPolicy(s, !enabled, "", func(next *selfStudioPolicy, now time.Time) {
		switch kind {
		case "expand":
			next.AutoExpand = enabled
		case "promote":
			next.AutoPromote = enabled
		default:
			// 打开已存在的快训不会偷偷延长租约或改成常驻授权。
			if enabled && next.Mode == "lease_15m" {
				return
			}
			next.Mode = "off"
			if enabled {
				next.Mode = "smart_screen"
			}
			next.PrevMode = next.Mode
			next.LeaseEndUnix = 0
		}
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "本机采集策略未完全应用", "detail": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "status": result.Status, "enabled": enabled, "mode": result.Mode, "undo_token": result.undoToken,
		"self_capture_enabled": result.SelfCaptureEnabled, "capture_requested": result.CaptureRequested, "dpid_synced": result.Synced,
	})
}

func (s *server) apiSelfToggle(w http.ResponseWriter, r *http.Request) { s.studioToggle(w, r, "self") }
func (s *server) apiAutoExpandToggle(w http.ResponseWriter, r *http.Request) {
	s.studioToggle(w, r, "expand")
}
func (s *server) apiAutoPromoteToggle(w http.ResponseWriter, r *http.Request) {
	s.studioToggle(w, r, "promote")
}

// apiSelfIfaces returns the current /sys/class/net enumeration filtered
// against the v5.5 self-interface picker rules. Useful as a preview
// before flipping the toggle.
//
// Implemented directly here (vs. calling into capture.DiscoverSelfCandidates)
// to avoid taking a dependency on the dpid package from hnc_httpd —
// they ship as separate binaries.
// v5.20: 蜂窝名字表改用 iface_patterns.go 的跨 SoC 统一表(新增展锐 seth_* / sipa_eth*)。
var selfPositive = []*regexp.Regexp{
	hncCellIfaceRE,
	regexp.MustCompile(`^wlan0$`),
	regexp.MustCompile(`^eth\d+$`),
	regexp.MustCompile(`^tun\d+$`),
	regexp.MustCompile(`(?i)^meta\d*$`),
	regexp.MustCompile(`^vpn\d+$`),
	regexp.MustCompile(`^wg\d+$`),
	regexp.MustCompile(`^tailscale\d+$`),
	regexp.MustCompile(`^utun\d+$`),
}
var selfNegative = []*regexp.Regexp{
	regexp.MustCompile(`^lo$`),
	regexp.MustCompile(`^dummy\d*$`),
	hncAPIfaceRE,
	regexp.MustCompile(`^softap$`),
	hncAPMaybeIfaceRE,
}

func (s *server) apiSelfIfaces(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Name      string `json:"name"`
		OperState string `json:"oper_state"`
		RxBytes   uint64 `json:"rx_bytes"`
		Eligible  bool   `json:"eligible"`
		Reason    string `json:"reason,omitempty"`
	}
	var out []item

	// 当前代次的明确停用或探测结果优先，避免把上次热点误作本机上游排除。
	apIface, settled := hotspotRuntimeHint(s.hncDir, readLiveHotspotState(s.hncDir))
	if !settled {
		apIface = hotspotFileHint(s.hncDir, "hotspot_iface")
		if apIface == "" {
			apIface = s.savedHotspotIface()
		}
	}

	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"error": err.Error()})
		return
	}
	for _, e := range entries {
		name := e.Name()
		it := item{Name: name}
		st, _ := os.ReadFile(filepath.Join("/sys/class/net", name, "operstate"))
		it.OperState = strings.TrimSpace(string(st))
		rxRaw, _ := os.ReadFile(filepath.Join("/sys/class/net", name, "statistics/rx_bytes"))
		it.RxBytes, _ = strconv.ParseUint(strings.TrimSpace(string(rxRaw)), 10, 64)

		// Eligibility check
		switch {
		case name == apIface:
			it.Reason = "is hotspot AP (already captured by main HNC)"
		case matchAnyRE(selfNegative, name):
			it.Reason = "name matches AP/virtual exclude pattern"
		case !matchAnyRE(selfPositive, name):
			it.Reason = "name does not match any self-iface positive pattern"
		case it.OperState != "up" && it.OperState != "unknown":
			it.Reason = "operstate=" + it.OperState
		case it.RxBytes < 1000:
			it.Reason = "rx_bytes too low (likely phantom)"
		default:
			it.Eligible = true
		}
		out = append(out, it)
	}
	// Eligible first, then by rx desc within each group
	sort.Slice(out, func(i, j int) bool {
		if out[i].Eligible != out[j].Eligible {
			return out[i].Eligible
		}
		return out[i].RxBytes > out[j].RxBytes
	})
	// Also report the toggle state
	_, ferr := os.Stat(s.selfFlagPath())
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"enabled":   ferr == nil,
		"ifaces":    out,
		"ap_iface":  apIface,
		"flag_path": s.selfFlagPath(),
	})
}

func matchAnyRE(rs []*regexp.Regexp, name string) bool {
	for _, re := range rs {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// apiSelfAttrib returns the most recent N rows from today's
// self_attrib.YYYYMMDD.jsonl. Default N=200; ?limit=N overrides up to 2000.
func (s *server) apiSelfAttrib(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 2000 {
			limit = n
		}
	}
	// Find most recent self_attrib.*.jsonl (data/self_studio/ preferred, fallback run/)
	chosenPath := map[string]string{}
	anyDirOK := false
	var lastDirErr error
	for _, dir := range selfStudioScanDirs(s.hncDir) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			lastDirErr = err
			continue
		}
		anyDirOK = true
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			n := e.Name()
			if strings.HasPrefix(n, "self_attrib.") && strings.HasSuffix(n, ".jsonl") {
				if _, seen := chosenPath[n]; !seen {
					chosenPath[n] = filepath.Join(dir, n)
				}
			}
		}
	}
	if !anyDirOK && lastDirErr != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"error": lastDirErr.Error()})
		return
	}
	files := make([]string, 0, len(chosenPath))
	for n := range chosenPath {
		files = append(files, n)
	}
	if len(files) == 0 {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"observations": []interface{}{},
			"note":         "no self_attrib JSONL files yet (sampler may not have run)",
		})
		return
	}
	sort.Strings(files)
	latest := files[len(files)-1]
	f, err := os.Open(chosenPath[latest])
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer f.Close()
	// v5.9.0: ring buffer of the last `limit` lines instead of slurping the
	// whole file into a []string — the sampler appends every 5s, so a busy
	// day's file is large; memory here is now bounded by limit×line-length
	// regardless of file size. `total` keeps its old meaning (lines in file).
	ring := make([]string, limit)
	total := 0
	sc := bufio.NewScanner(f)
	// v5.8.2 (audit): 1MB/line is already far above any real self_attrib JSONL
	// record; the old 16MB cap was needlessly large.
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		ring[total%limit] = sc.Text()
		total++
	}
	n := total
	if n > limit {
		n = limit
	}
	// Parse each as JSON to validate (and produce structured response)
	out := make([]interface{}, 0, n)
	for i := total - n; i < total; i++ {
		var obj interface{}
		if err := json.Unmarshal([]byte(ring[i%limit]), &obj); err == nil {
			out = append(out, obj)
		}
	}
	// v5.16: ?latest=1 —— 只要最新一次采样的连接列表, 并用 DPI 反查表补上远端域名
	// (WebUI「本机连接明细」用)。remote 形如 "1.2.3.4:443" / "[2409::1]:443"。
	if r.URL.Query().Get("latest") == "1" && len(out) > 0 {
		names := s.loadIPNames()
		last, _ := out[len(out)-1].(map[string]interface{})
		conns, _ := last["conns"].([]interface{})
		for _, c := range conns {
			m, _ := c.(map[string]interface{})
			host, _, err := net.SplitHostPort(asString(m["remote"]))
			if err != nil {
				continue
			}
			if ip := net.ParseIP(host); ip != nil {
				if n, ok := names[ip.String()]; ok && dpiOwnerMatches(n.Client, selfDPIClient, "") {
					m["name"] = n.Name
					if n.AppName != "" {
						m["app"] = n.AppName
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"file": latest, "t": last["t"], "conns": conns})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"file":         latest,
		"observations": out,
		"shown":        len(out),
		"total":        total,
	})
}
