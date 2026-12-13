// rc30.6: per-application rate limit configuration actions.
//
// Storage strategy: a canonical JSON file for round-tripping and inspection,
// plus a flat companion file consumed by apply_app_limits.sh (the shell
// tool that writes the actual iptables MARK + tc class rules). Two formats
// instead of one because Android shells lack jq and parsing JSON in awk is
// fragile.
//
// JSON layout (data/app_limits.json):
//
//	{
//	  "version": 1,
//	  "items": [
//	    {"mac": "aa:bb:cc:dd:ee:01", "app_id": "douyin", "down_mbps": 1.0}
//	  ]
//	}
//
// Flat layout (data/app_limits.flat), one line per entry:
//
//	<mac> <app_id> <down_mbps>
//
// Actions:
//
//	app_limit_set    {mac, app_id, down_mbps}   set / replace
//	app_limit_clear  {mac, app_id?}             clear one or all for a mac
package main

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	appLimitsJSONRelPath = "data/app_limits.json"
	appLimitsFlatRelPath = "data/app_limits.flat"
)

type AppLimitItem struct {
	MAC      string  `json:"mac"`
	AppID    string  `json:"app_id"`
	DownMbps float64 `json:"down_mbps"`
}

type AppLimitFile struct {
	Version int            `json:"version"`
	Items   []AppLimitItem `json:"items"`
}

var appLimitMu sync.Mutex

// actionAppLimitSet adds or replaces a (mac, app_id) → down_mbps entry.
//
//	mac:     canonical aa:bb:cc:dd:ee:ff (lowercase or upper accepted)
//	app_id:  classifier rule ID (e.g. "douyin", "weixin", or "user:xxx")
//	down_mbps: target downlink in Mbps, 0 = clear
func actionAppLimitSet(hncDir string, p map[string]string) actionResp {
	mac := canonMAC(p["mac"])
	if mac == "" {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	appID := strings.TrimSpace(p["app_id"])
	if !validAppID(appID) {
		return actionResp{OK: false, Error: "bad params", Detail: "app_id must be 1-64 chars [A-Za-z0-9_.-] or user:[A-Za-z0-9_.-]{1,59}"}
	}
	rateStr := strings.TrimSpace(p["down_mbps"])
	rate, err := strconv.ParseFloat(rateStr, 64)
	// v5.11: ParseFloat 接受 "NaN", 而 NaN 与任何数比较都为 false, 会绕过范围
	// 检查, 直到 json.Marshal 才失败 → 返回 500 "write failed" 而非 400。
	if err != nil || math.IsNaN(rate) || rate < 0 || rate > 10000 {
		return actionResp{OK: false, Error: "bad params", Detail: "down_mbps must be 0..10000"}
	}

	// 同设备的弱网 netem 和单应用限速子类不能共占下行队列，清除操作始终放行。
	if rate > 0 {
		dm, _, err := rulesStore.GetDeviceMap(hncDir, mac)
		if err != nil {
			return actionResp{Error: "rules.json read failed", Detail: err.Error()}
		}
		if r := appSubtreeGuard(dm); !r.OK {
			return r
		}
	}

	appLimitMu.Lock()
	defer appLimitMu.Unlock()

	file, err := readAppLimits(hncDir)
	if err != nil {
		return actionResp{OK: false, Status: actionStatusFailed, Error: "read failed", Detail: err.Error()}
	}
	// Replace if exists, else append.
	found := false
	for i := range file.Items {
		if file.Items[i].MAC == mac && file.Items[i].AppID == appID {
			file.Items[i].DownMbps = rate
			found = true
			break
		}
	}
	if !found {
		if rate == 0 {
			// Nothing to clear and nothing to set.
			return actionResp{OK: true, Detail: "no-op (rate=0 and no existing entry)"}
		}
		// 应用标记仅占 [31:26]，0 表示未分类。仍允许编辑、清除或缩减旧版超额配置。
		if len(file.Items) >= v6AppLimitMaxSlots {
			return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "应用限速最多同时保存 63 条规则。请先移除不再使用的规则。"}
		}
		file.Items = append(file.Items, AppLimitItem{MAC: mac, AppID: appID, DownMbps: rate})
	}
	// Rate=0 means: clear this entry.
	if rate == 0 {
		filtered := file.Items[:0]
		for _, it := range file.Items {
			if !(it.MAC == mac && it.AppID == appID) {
				filtered = append(filtered, it)
			}
		}
		file.Items = filtered
	}
	if err := saveAppLimits(hncDir, file); err != nil {
		return appLimitSaveFailure(err)
	}
	if rate == 0 {
		return appLimitPending(hncDir, fmt.Sprintf("cleared %s/%s", mac, appID))
	}
	return appLimitPending(hncDir, fmt.Sprintf("set %s/%s = %.2f Mbps", mac, appID, rate))
}

// actionAppLimitClear removes one or all app limits for a MAC.
//
//	mac:     required
//	app_id:  optional. Empty = clear all entries for this MAC.
func actionAppLimitClear(hncDir string, p map[string]string) actionResp {
	mac := canonMAC(p["mac"])
	if mac == "" {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	appID := strings.TrimSpace(p["app_id"])
	if appID != "" && !validAppID(appID) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid app_id"}
	}

	appLimitMu.Lock()
	defer appLimitMu.Unlock()

	file, err := readAppLimits(hncDir)
	if err != nil {
		return actionResp{OK: false, Status: actionStatusFailed, Error: "read failed", Detail: err.Error()}
	}
	before := len(file.Items)
	filtered := file.Items[:0]
	for _, it := range file.Items {
		if it.MAC != mac {
			filtered = append(filtered, it)
			continue
		}
		if appID != "" && it.AppID != appID {
			filtered = append(filtered, it)
		}
	}
	file.Items = filtered
	if err := saveAppLimits(hncDir, file); err != nil {
		return appLimitSaveFailure(err)
	}
	removed := before - len(file.Items)
	return appLimitPending(hncDir, fmt.Sprintf("cleared %d entry(s)", removed))
}

// 旧版只读调用方在损坏时不执行任何应用限速。修改入口须使用 readAppLimits，
// 防止将读取失败或损坏的配置以空列表写回。
func loadAppLimits(hncDir string) AppLimitFile {
	file, err := readAppLimits(hncDir)
	if err != nil {
		return AppLimitFile{Version: 1, Items: []AppLimitItem{}}
	}
	return file
}

const appLimitConfigMaxBytes = 1 << 20

func readAppLimits(hncDir string) (AppLimitFile, error) {
	b, err := readStatusFile(filepath.Join(hncDir, appLimitsJSONRelPath), appLimitConfigMaxBytes)
	if os.IsNotExist(err) {
		return AppLimitFile{Version: 1, Items: []AppLimitItem{}}, nil
	}
	if err != nil {
		return AppLimitFile{}, err
	}
	f, err := decodeAppLimits(b)
	if err == nil {
		for i := range f.Items {
			f.Items[i].MAC = canonMAC(f.Items[i].MAC)
		}
	}
	return f, err
}

// 缺省的旧字段允许沿用零值，显式 null 不能被当成关闭限速或版本 0。
// 与脚本一致，旧版大小写可兼容，重复字段（含大小写别名）应拒绝。
var appLimitNumbers = jsonv2.WithUnmarshalers(jsonv2.JoinUnmarshalers(
	jsonv2.UnmarshalFunc(func(b []byte, v *float64) error {
		n, err := strconv.ParseFloat(string(b), 64)
		*v = n
		return err
	}),
	jsonv2.UnmarshalFunc(func(b []byte, v *int) error {
		n, err := strconv.Atoi(string(b))
		*v = n
		return err
	}),
))

func decodeAppLimits(b []byte) (AppLimitFile, error) {
	var f *AppLimitFile
	if err := jsonv2.Unmarshal(b, &f, appLimitNumbers, jsonv2.MatchCaseInsensitiveNames(true), json.MatchCaseSensitiveDelimiter(true)); err != nil {
		return AppLimitFile{}, err
	}
	if f == nil || f.Version < 0 || f.Version > 1 {
		return AppLimitFile{}, errors.New("app_limits.json 格式或版本无效")
	}
	seen := make(map[string]bool, len(f.Items))
	for i := range f.Items {
		it := &f.Items[i]
		mac := canonMAC(it.MAC)
		key := appLimitOwnerKey(mac, it.AppID)
		if mac == "" || !validAppID(it.AppID) || it.DownMbps < 0 || it.DownMbps > 10000 || seen[key] {
			return AppLimitFile{}, fmt.Errorf("app_limits.json 第 %d 项无效或重复", i+1)
		}
		seen[key] = true
	}
	if f.Items == nil {
		f.Items = []AppLimitItem{}
	}
	return *f, nil
}

var errAppLimitRollback = errors.New("应用限速配置恢复失败")

func appLimitSaveFailure(err error) actionResp {
	r := actionResp{OK: false, Error: "write failed", Status: actionStatusFailed, Detail: err.Error()}
	if errors.Is(err, errAppLimitRollback) {
		r.Status = actionStatusPartial
		r.Steps = map[string]string{"config": actionStepPartial, "rollback": actionStepFailed, "watchdog": actionStepSkipped}
	}
	return r
}

// appLimitFlatBytes 供手动设置与整机恢复共用，保证 shell 伴生文件一致。
func appLimitFlatBytes(file AppLimitFile) []byte {
	var flat []byte
	for _, it := range file.Items {
		if it.DownMbps <= 0 {
			continue
		}
		flat = append(flat, []byte(fmt.Sprintf("%s %s %g\n", canonMAC(it.MAC), it.AppID, it.DownMbps))...)
	}

	return flat
}

// 只在启动时从有效的配置源恢复伴生文件。不会把损坏的 JSON 或旧版
// 仅存的 flat 当作空配置，也不在每次读取时反复触发同步。
func repairAppLimitFlat(hncDir string) error {
	appLimitMu.Lock()
	defer appLimitMu.Unlock()
	if _, err := os.Lstat(filepath.Join(hncDir, appLimitsJSONRelPath)); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	file, err := readAppLimits(hncDir)
	if err != nil {
		return err
	}
	path := filepath.Join(hncDir, appLimitsFlatRelPath)
	old, err := readDPIRulesFile(path, appLimitConfigMaxBytes)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	want := appLimitFlatBytes(file)
	if err == nil && bytes.Equal(old, want) {
		return nil
	}
	if err := writeFileAtomicWithPerm(path, want, 0644); err != nil {
		return err
	}
	return triggerAppLimitApply(hncDir)
}

// 先同步两个临时文件，再依次发布。第二次发布失败时恢复先前的 JSON。
func saveAppLimits(hncDir string, file AppLimitFile) error {
	if err := os.MkdirAll(filepath.Join(hncDir, "data"), 0o755); err != nil {
		return err
	}
	file.Version = 1

	// 1) 准备 JSON 数据
	jb, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	if len(jb) > appLimitConfigMaxBytes {
		return errors.New("app_limits.json 超过大小限制")
	}

	// 2) 准备 flat 数据
	flat := appLimitFlatBytes(file)

	// 3) 两份唯一临时文件都写盘并落盘同步
	jpath := filepath.Join(hncDir, appLimitsJSONRelPath)
	fpath := filepath.Join(hncDir, appLimitsFlatRelPath)

	jtmp, err := createSyncedTempFile(jpath, jb, 0o644)
	if err != nil {
		return fmt.Errorf("write json tmp: %w", err)
	}
	ftmp, err := createSyncedTempFile(fpath, flat, 0o644)
	if err != nil {
		_ = os.Remove(jtmp) // 回滚 JSON tmp
		return fmt.Errorf("write flat tmp: %w", err)
	}

	// 两份临时文件都已同步。再准备旧 JSON 的恢复副本，避免第二次 rename
	// 失败后才遇到磁盘空间不足。进程断电窗口由启动时的 flat 重建路径处理。
	defer os.Remove(jtmp)
	defer os.Remove(ftmp)
	old, oldErr := readDPIRulesFile(jpath, appLimitConfigMaxBytes)
	if oldErr != nil && !os.IsNotExist(oldErr) {
		return fmt.Errorf("read old app limits: %w", oldErr)
	}
	var rollback string
	if oldErr == nil {
		rollback, err = createSyncedTempFile(jpath, old, 0644)
		if err != nil {
			return fmt.Errorf("prepare app limits rollback: %w", err)
		}
		defer os.Remove(rollback)
	}
	if err := os.Rename(jtmp, jpath); err != nil {
		return fmt.Errorf("rename json: %w", err)
	}
	if err := os.Rename(ftmp, fpath); err != nil {
		var restoreErr error
		if rollback == "" {
			restoreErr = os.Remove(jpath)
		} else {
			restoreErr = os.Rename(rollback, jpath)
		}
		if restoreErr != nil {
			return fmt.Errorf("%w: rename flat: %v, rollback: %v", errAppLimitRollback, err, restoreErr)
		}
		return fmt.Errorf("rename flat (json restored): %w", err)
	}
	return nil
}

// 只通知看门狗，不等待或假定内核规则已生效。原子替换不跟随旧标记的符号链接。
func triggerAppLimitApply(hncDir string) error {
	marker := filepath.Join(hncDir, "run", "app_limit.dirty")
	if err := os.MkdirAll(filepath.Dir(marker), 0700); err != nil {
		return err
	}
	return writeFileAtomicWithPerm(marker, nil, 0600)
}

func appLimitPending(hncDir, detail string) actionResp {
	r := actionResp{OK: true, Status: actionStatusPendingSync, Detail: detail, Steps: map[string]string{"config": actionStepApplied, "watchdog": actionStepPending}}
	if err := triggerAppLimitApply(hncDir); err != nil {
		r.OK = false
		r.Status = actionStatusPartial
		r.Error = "watchdog notification failed"
		r.Detail = "配置已保存，未能通知看门狗：" + err.Error()
		r.Steps["watchdog"] = actionStepFailed
	}
	return r
}

// loadAppLimitMapsWithUserRules 将 data/dpi_user_rules.json 用户纠正规则(含 user:xxx 自定义应用)
// 合并进应用限速的 app_id→IP 候选表与 IP→应用共享判据表, 与 bin/apply_app_limits.sh 严格同源。
func loadAppLimitMapsWithUserRules(hncDir string, names map[string]ipName, now time.Time) (map[string][]string, map[string]string) {
	session := dpiSession(hncDir)
	appIPs := loadIPAppFlat(hncDir)
	if session != dpiSession(hncDir) {
		session = ""
		clear(appIPs)
	}
	filterDPINames(names, session)
	nameApp := ipNameAppMapForDir(hncDir, names)
	userRules := readDPIUserRules(hncDir)
	if len(userRules) == 0 {
		return appIPs, nameApp
	}

	nowUnix := now.Unix()
	domainOwner := map[string]string{}
	var ipRules []dpiUserRule
	for _, r := range userRules {
		if !r.live(nowUnix) || r.AppID == "" || r.Value == "" {
			continue
		}
		switch r.Kind {
		case "domain":
			d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Value)), ".")
			if d != "" {
				domainOwner[d] = r.AppID
			}
		case "ip":
			if r.Port == 0 {
				ipRules = append(ipRules, r)
			} // 不能把单端口规则扩大为整 IP
		}
	}

	appendUniqueIP := func(owner, appID, ip string) {
		appID = appLimitOwnerKey(owner, appID)
		for _, ex := range appIPs[appID] {
			if ex == ip {
				return
			}
		}
		appIPs[appID] = append(appIPs[appID], ip)
	}

	matchUserDomain := func(host string) string {
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		for h != "" {
			if appID, ok := domainOwner[h]; ok {
				return appID
			}
			i := strings.IndexByte(h, '.')
			if i < 0 {
				break
			}
			h = h[i+1:]
		}
		return ""
	}

	if len(domainOwner) > 0 {
		for ip, n := range names {
			if !appLimitOwnerValid(n.Client) || n.Name == "" || isPrivateIP(ip) || net.ParseIP(ip) == nil {
				continue
			}
			uApp := matchUserDomain(n.Name)
			if uApp == "" {
				continue
			}
			ipCanon := net.ParseIP(ip).String()
			appendUniqueIP(n.Client, uApp, ipCanon)
			if isAppCtlSharedOrMultiTenantDomain(hncDir, n.Name) || builtinAppLimitOnlySharedInfra().Match(n.Name) {
				nameApp[ipCanon] = appLimitSharedInfraSentinel
				continue
			}
			if payOwner := appCtlForeignPaymentOwner(n.Name); payOwner != "" && uApp != payOwner {
				nameApp[ipCanon] = payOwner
				continue
			}
			nameApp[ipCanon] = uApp
		}
	}

	for _, r := range ipRules {
		parsed := net.ParseIP(strings.TrimSpace(r.Value))
		if parsed == nil {
			continue
		}
		ipCanon := parsed.String()
		if isPrivateIP(ipCanon) {
			continue
		}
		appendUniqueIP("*", r.AppID, ipCanon)
		if nm, ok := names[ipCanon]; ok && nm.Name != "" {
			if isAppCtlSharedOrMultiTenantDomain(hncDir, nm.Name) || builtinAppLimitOnlySharedInfra().Match(nm.Name) {
				nameApp[ipCanon] = appLimitSharedInfraSentinel
				continue
			}
			if payOwner := appCtlForeignPaymentOwner(nm.Name); payOwner != "" && r.AppID != payOwner {
				nameApp[ipCanon] = payOwner
				continue
			}
		}
		nameApp[ipCanon] = r.AppID
	}

	return appIPs, nameApp
}

// rc30.6: read current app rate limit config. Mirrors data/app_limits.json
// but in a stable shape for WebUI consumption.
//
//	GET /api/app_limits
//	→ {"ok":true,"items":[{"mac":"...","app_id":"...","down_mbps":1.0}, ...]}
//
// v5.20: 每条附 ips_total / ips_shared_skipped / ips_limited / ip_stats_source
// (见 app_limit_shared.go); 顶层 include_shared_ips 反映逃生口开关。
func (s *server) apiAppLimits(w http.ResponseWriter, r *http.Request) {
	file, err := readAppLimits(s.hncDir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": "应用限速配置读取失败", "items": []appLimitView{}})
		return
	}
	realN := len(file.Items)
	include := appLimitIncludeShared(s.hncDir)
	items := s.simMergeAppLimits(file.Items) // 模拟环境; 关闭时原样
	appIPs, nameApp := loadAppLimitMapsWithUserRules(s.hncDir, s.loadIPNames(), time.Now())
	views := appLimitViews(items, realN, appIPs, nameApp, include)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":                 true,
		"items":              views,
		"include_shared_ips": include,
	})
}

func canonMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 17 {
		return ""
	}
	for i, c := range s {
		switch i {
		case 2, 5, 8, 11, 14:
			if c != ':' && c != '-' {
				return ""
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return ""
			}
		}
	}
	return strings.ReplaceAll(s, "-", ":")
}

func isAppIDTokenChar(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
}

func validAppID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	if strings.HasPrefix(s, "user:") {
		rest := s[len("user:"):]
		if len(rest) < 1 || len(rest) > 59 {
			return false
		}
		for _, c := range rest {
			if !isAppIDTokenChar(c) {
				return false
			}
		}
		return true
	}
	for _, c := range s {
		if !isAppIDTokenChar(c) {
			return false
		}
	}
	return true
}
