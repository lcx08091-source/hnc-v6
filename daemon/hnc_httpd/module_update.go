package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// 只在用户手动检查时读取两个固定源之一。这里不下载、安装或更改管理器订阅。
const hncUpdateRepo = "lcx08091-source/hnc-v6"
const hncUpdateRaw = "https://raw.githubusercontent.com/" + hncUpdateRepo + "/"
const hncReleases = "https://github.com/" + hncUpdateRepo + "/releases/"
const hncManifestMax = 8192

var hncReleaseVersion = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(alpha|beta|rc)\.?([0-9]+)((?:\.[0-9]+){0,3}))?(-(?:hotfix|hf)[0-9]+(?:\.[0-9]+)?)?$`)

type moduleManifest struct {
	Version   string `json:"version"`
	Code      int    `json:"versionCode"`
	Zip       string `json:"zipUrl"`
	Changelog string `json:"changelog"`
}

func moduleManifestURL(channel string) string {
	switch channel {
	case "stable":
		return hncUpdateRaw + "main/update.json"
	case "dev":
		return hncUpdateRaw + "dev/update-dev.json"
	default:
		return ""
	}
}

func (m moduleManifest) packageURL(arch string) string {
	suffix := "arm64"
	if arch == "arm" {
		suffix = "armv7"
	} else if arch != "arm64" {
		return ""
	}
	return hncReleases + "download/" + m.Version + "/HNC-" + strings.ReplaceAll(m.Version, ".", "_") + "-" + suffix + ".zip"
}

// v6 正式版的末四位是补丁号，下一小版本的预发布占用当前系列的保留区。
// 例如 v6.1.1 = 6010001，v6.2.0-rc.1 = 6019301，v6.2.0 = 6020000。
// 先核对系列和区间，避免把带错 versionCode 的旧版提示成更新。
func (m moduleManifest) validVersion(channel string) bool {
	if len(m.Version) > 64 || m.Code < 1000000 || m.Code > 999999999 || moduleManifestURL(channel) == "" {
		return false
	}
	match := hncReleaseVersion.FindStringSubmatch(m.Version)
	if match == nil {
		return false
	}
	major, err1 := strconv.Atoi(match[1])
	minor, err2 := strconv.Atoi(match[2])
	patch, err3 := strconv.Atoi(match[3])
	if err1 != nil || err2 != nil || err3 != nil || major > 999 || minor > 99 || patch >= 9100 {
		return false
	}
	series, tail := major*100+minor, m.Code%10000
	stage, hotfix := match[4], match[7] != ""
	if stage == "" {
		// 旧版曾把补丁号乘以 100，hotfix 也可能单独递增版本码。
		return m.Code/10000 == series && tail < 9100 && (major < 6 || hotfix || tail == patch)
	}
	if channel != "dev" || m.Code/10000 != series-1 {
		return false
	}
	base, end := 9300, 9999
	switch stage {
	case "alpha":
		base, end = 9100, 9199
	case "beta":
		base, end = 9200, 9299
	}
	if tail <= base || tail > end {
		return false
	}
	if match[6] != "" || hotfix {
		// 旧式多段候选号及热修订没有唯一的序号换算方式。
		return true
	}
	n, err := strconv.Atoi(match[5])
	return err == nil && n == tail-base
}

func (m moduleManifest) valid(channel string) bool {
	return m.validVersion(channel) && m.Zip == m.packageURL("arm64") && m.Changelog == hncUpdateRaw+m.Version+"/CHANGELOG.md"
}

func fetchModuleManifest(ctx context.Context, channel string, transport http.RoundTripper) (moduleManifest, error) {
	var m moduleManifest
	source := moduleManifestURL(channel)
	if source == "" {
		return m, errors.New("未知更新通道")
	}
	client := http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return m, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return m, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return m, errors.New("无法获取更新清单")
	}
	// json/v2 默认拒绝重复字段，避免不同客户端选择不同的版本码或资产。
	b, err := io.ReadAll(io.LimitReader(resp.Body, hncManifestMax+1))
	if err != nil || len(b) > hncManifestMax || json.Unmarshal(b, &m) != nil || !m.valid(channel) {
		return moduleManifest{}, errors.New("更新清单校验失败")
	}
	return m, nil
}

func (s *server) apiModuleUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	channel := r.URL.Query().Get("channel")
	if channel == "" {
		channel = "stable"
	}
	if moduleManifestURL(channel) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "未知更新通道"})
		return
	}
	m, err := fetchModuleManifest(r.Context(), channel, nil)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "无法读取或验证 GitHub 更新清单，请稍后再试"})
		return
	}
	cur, _ := strconv.Atoi(s.serverVersionCode())
	rb := s.rollbackStatus()
	release, download := hncReleases+"tag/"+m.Version, m.packageURL(runtime.GOARCH)
	// 已读只影响横幅。固定期间即使重复安装同一失败码，启动脚本也不会解除固定。
	if rb != nil && rb.Pinned && rb.To == strconv.Itoa(cur) && rb.From == strconv.Itoa(m.Code) {
		release, download = "", ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"channel": channel, "current": s.serverVersion(), "current_code": cur,
		"version": m.Version, "version_code": m.Code, "release_url": release, "rollback": rb,
		"download_url": download, "preview": m.Code%10000 >= 9101,
	})
}
