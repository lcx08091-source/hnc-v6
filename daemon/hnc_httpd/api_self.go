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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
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
	_, selfErr := os.Stat(s.selfFlagPath())
	selfEnabled := selfErr == nil
	path := filepath.Join(s.hncDir, "run", "dpi_state.json")
	raw, err := readJSON(path)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"available": false,
			"enabled":   selfEnabled,
			"error":     err.Error(),
		})
		return
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"available": false,
			"enabled":   selfEnabled,
			"error":     "dpi_state.json: top-level not an object",
		})
		return
	}
	selfBlock, _ := m["self"]
	// v5.6.0-rc6: include the auto-expand flag state so the WebUI can
	// reflect it in the settings toggle on initial load (without an extra
	// round-trip).
	_, aeErr := os.Stat(s.autoExpandFlagPath())
	autoExpandEnabled := aeErr == nil
	_, apErr := os.Stat(s.autoPromoteFlagPath())
	autoPromoteEnabled := apErr == nil
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"available":            true,
		"enabled":              selfEnabled,
		"self":                 selfBlock, // may be nil if disabled / not yet populated
		"auto_expand_enabled":  autoExpandEnabled,
		"auto_promote_enabled": autoPromoteEnabled,
	})
}

// flipFlagFile is the shared implementation for any "POST /api/x/toggle"
// endpoint that maps a boolean to the presence/absence of a flag file.
// Centralized in v5.6.0-rc6 so adding more toggle endpoints (auto-expand,
// future v5.7 candidate-approval, etc) doesn't grow boilerplate.
//
// note: short human-readable hint for the response (e.g. "dpid picks up
// the change within 5s on its next sampler tick").
func (s *server) flipFlagFile(w http.ResponseWriter, r *http.Request, flagPath, note string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Enabled == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'enabled' field"})
		return
	}
	if *body.Enabled {
		if err := writeFileAtomic(flagPath, []byte("enabled\n")); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	} else {
		if err := os.Remove(flagPath); err != nil && !os.IsNotExist(err) {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"enabled": *body.Enabled,
		"note":    note,
	})
}

// apiSelfToggle is the POST endpoint that flips the self_capture flag.
// body: {"enabled": true | false}. Empty body / missing key is rejected.
func (s *server) apiSelfToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Enabled == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'enabled' field"})
		return
	}
	mode := "off"
	if *body.Enabled {
		mode = "smart_screen"
		studioMu.Lock()
		ensureStudioPolicyLocked(s)
		if studioPolicy.Mode == "lease_15m" {
			mode = "lease_15m"
		}
		studioMu.Unlock()
		if mode == "smart_screen" {
			_ = actionSelfStudioStart(s, map[string]string{"mode": mode})
		}
	} else {
		_ = actionSelfStudioStart(s, map[string]string{"mode": "off"})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"enabled": *body.Enabled,
		"mode":    mode,
		"note":    "synced with unified screen-aware resident controller",
	})
}

func (s *server) apiAutoExpandToggle(w http.ResponseWriter, r *http.Request) {
	s.flipFlagFile(w, r, s.autoExpandFlagPath(),
		"auto-expander goroutine will pick up the change within 60s on its next tick")
	studioMu.Lock()
	ensureStudioPolicyLocked(s)
	_, err := os.Stat(s.autoExpandFlagPath())
	studioPolicy.AutoExpand = err == nil
	saveStudioPolicyLocked(s.hncDir)
	studioMu.Unlock()
}

func (s *server) apiAutoPromoteToggle(w http.ResponseWriter, r *http.Request) {
	s.flipFlagFile(w, r, s.autoPromoteFlagPath(),
		"candidate goroutine will pick up the change within 60s on its next tick")
	studioMu.Lock()
	ensureStudioPolicyLocked(s)
	_, err := os.Stat(s.autoPromoteFlagPath())
	studioPolicy.AutoPromote = err == nil
	saveStudioPolicyLocked(s.hncDir)
	studioMu.Unlock()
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

	// Read the currently-bound AP iface so we can mark it explicitly.
	apIface := ""
	if b, err := os.ReadFile(filepath.Join(s.hncDir, "run", "hotspot_iface")); err == nil {
		apIface = strings.TrimSpace(string(b))
	}
	if apIface == "" {
		apIface = s.currentHotspotIface()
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
