// api_export.go — v5.5 export packager.
//
//   POST /api/export                     build a zip from time range
//   GET  /api/exports                    list built zips
//   GET  /api/exports/<name>             download
//
// Replaces AHNC's export workflow. The export captures everything Claude
// needs to do offline rule analysis WITHOUT a raw pcap (HNC has already
// parsed everything in real-time; the parsed metadata is enough).
//
// Zip layout:
//
//   manifest.json                schema v3, includes device + HNC version
//   dpi_state.json               current snapshot at export time
//   self_attrib/                 self_attrib.YYYYMMDD.jsonl files in range
//   stats/                       stats.YYYYMMDD.jsonl files in range
//   ip_app_map.json              current IP → app reverse map
//   dpi_rules.d/                 point-in-time copy of rule files

package main

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	osExec "os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/output"
)

const (
	exportSchemaVersion  = "3"
	exportGetpropTimeout = 2 * time.Second
	exportTmpMaxAge      = time.Hour
	exportMaxKeepFiles   = 10
	exportMaxKeepBytes   = int64(128 << 20)
)

var (
	exportBuildPropPaths = []string{
		"/system/build.prop",
		"/product/etc/build.prop",
		"/vendor/build.prop",
	}
	exportStaticPropsOnce sync.Once
	exportStaticProps     map[string]string
	exportGetpropExec     = defaultExportGetpropExec
	exportCreateZipFile   = func(path string) (io.WriteCloser, error) {
		return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	}
)

func parseBuildPropFiles(paths []string) map[string]string {
	props := make(map[string]string, 64)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			eq := strings.IndexByte(line, '=')
			if eq <= 0 {
				continue
			}
			k := strings.TrimSpace(line[:eq])
			v := strings.Trim(strings.TrimSpace(line[eq+1:]), "\"")
			if k == "" || v == "" {
				continue
			}
			if props[k] == "" {
				props[k] = v
			}
		}
		_ = f.Close()
	}
	// Android Treble 分区属性别名回退(直接键存在时优先直接键)
	for _, alias := range [][2]string{
		{"ro.product.model", "ro.product.product.model"},
		{"ro.product.model", "ro.product.vendor.model"},
		{"ro.product.model", "ro.product.system.model"},
		{"ro.product.brand", "ro.product.product.brand"},
		{"ro.product.brand", "ro.product.vendor.brand"},
		{"ro.product.brand", "ro.product.system.brand"},
		{"ro.build.version.release", "ro.product.build.version.release"},
		{"ro.build.version.release", "ro.system.build.version.release"},
		{"ro.build.id", "ro.product.build.id"},
		{"ro.build.id", "ro.system.build.id"},
	} {
		if props[alias[0]] == "" && props[alias[1]] != "" {
			props[alias[0]] = props[alias[1]]
		}
	}
	return props
}

func getStaticBuildProp(key string) string {
	exportStaticPropsOnce.Do(func() {
		exportStaticProps = parseBuildPropFiles(exportBuildPropPaths)
	})
	return exportStaticProps[key]
}

func defaultExportGetpropExec(key string) (string, error) {
	binPath := ""
	for _, cand := range []string{"/system/bin/getprop", "/system/xbin/getprop", "/vendor/bin/getprop"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			binPath = cand
			break
		}
	}
	if binPath == "" {
		p, err := osExec.LookPath("getprop")
		if err != nil {
			return "", nil
		}
		binPath = p
	}
	return runIsolatedGetpropBin(exportGetpropTimeout, binPath, key)
}

func runIsolatedGetpropBin(timeout time.Duration, binPath string, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = exportGetpropTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := hardenCmd(osExec.CommandContext(ctx, binPath, args...))
	cmd.Env = hubSanitizedAndroidEnv()
	cmd.WaitDelay = 400 * time.Millisecond
	out, err := cmd.Output()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "", fmt.Errorf("getprop timed out after %v: %w", timeout, context.DeadlineExceeded)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func isExportTmpFile(name string) bool {
	return strings.HasSuffix(name, ".tmp") || strings.Contains(name, ".tmp.")
}

// 先为本次发布保留配额，再按修改时间保留旧件。墙钟回拨或时间相同
// 都不能把成功回执指向的文件当作过期导出。过期的临时文件另行回收。
func pruneExportsDir(exportsDir string, now time.Time, protectName string) error {
	entries, err := os.ReadDir(exportsDir)
	if err != nil {
		return err
	}
	type exportFileMeta struct {
		name    string
		size    int64
		modTime time.Time
	}
	files := make([]exportFileMeta, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		info, err := e.Info()
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if isExportTmpFile(n) {
			if !now.Before(info.ModTime()) && now.Sub(info.ModTime()) > exportTmpMaxAge {
				_ = os.Remove(filepath.Join(exportsDir, n))
			}
			continue
		}
		files = append(files, exportFileMeta{
			name:    n,
			size:    info.Size(),
			modTime: info.ModTime(),
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].name == protectName || files[j].name == protectName {
			return files[i].name == protectName && files[j].name != protectName
		}
		if !files[i].modTime.Equal(files[j].modTime) {
			return files[i].modTime.After(files[j].modTime)
		}
		return files[i].name > files[j].name
	})

	keptCount := 0
	var keptBytes int64
	for _, f := range files {
		if keptCount < exportMaxKeepFiles && f.size <= exportMaxKeepBytes-keptBytes {
			keptCount++
			keptBytes += f.size
			continue
		}
		if f.name == protectName {
			return errors.New("导出文件超过存储配额")
		}
		if err := os.Remove(filepath.Join(exportsDir, f.name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// 临时文件与成品同目录。硬链接只会发布完整文件，重名时拒绝覆盖旧链接。
// 配额清理后按下载入口的规则重新打开，核对文件身份、长度和 ZIP 目录。
func publishExport(tmp, full string) (int64, error) {
	defer os.Remove(tmp)
	staged, err := os.Lstat(tmp)
	if err != nil {
		return 0, err
	}
	if !staged.Mode().IsRegular() || staged.Size() <= 0 || staged.Size() > exportMaxKeepBytes {
		return 0, errors.New("导出文件无效或超过存储配额")
	}
	if err := os.Link(tmp, full); err != nil {
		return 0, err
	}
	published := false
	defer func() {
		if !published {
			if st, err := os.Lstat(full); err == nil && os.SameFile(staged, st) {
				_ = os.Remove(full)
			}
		}
	}()
	if err := pruneExportsDir(filepath.Dir(full), time.Now(), filepath.Base(full)); err != nil {
		return 0, err
	}
	f, info, err := openRegularNoFollow(full)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if !os.SameFile(staged, info) || info.Size() != staged.Size() {
		return 0, errors.New("清理后导出文件已变化")
	}
	if _, err = zip.NewReader(f, info.Size()); err != nil {
		return 0, err
	}
	published = true
	return info.Size(), nil
}

type exportRequest struct {
	From  int64    `json:"from"`
	To    int64    `json:"to"`
	Notes []string `json:"notes"`
}

type exportResponse struct {
	Status      string                 `json:"status"`
	Name        string                 `json:"name"`
	SizeBytes   int64                  `json:"size_bytes"`
	DownloadURL string                 `json:"download_url"`
	Manifest    map[string]interface{} `json:"manifest"`
}

type exportManifest struct {
	SchemaVersion string                 `json:"schema_version"`
	GeneratedAt   int64                  `json:"generated_at"`
	GeneratedISO  string                 `json:"generated_at_iso"`
	HNCVersion    string                 `json:"hnc_version"`
	TimeRange     map[string]interface{} `json:"time_range"`
	Device        map[string]string      `json:"device"`
	Tracks        map[string]trackInfo   `json:"tracks"`
	Notes         []string               `json:"notes,omitempty"`
}

type trackInfo struct {
	Scope       string   `json:"scope,omitempty"`
	SkippedRows int      `json:"skipped_rows,omitempty"`
	Included    bool     `json:"included"`
	FileCount   int      `json:"file_count"`
	BytesTotal  int64    `json:"bytes_total"`
	Files       []string `json:"files,omitempty"`
}

func (s *server) exportsDir() string {
	return filepath.Join(s.hncDir, "exports")
}

// 导出需要读取多份历史，串行打包限制峰值 IO。忙时直接返回 409。
var exportMu sync.Mutex

func (s *server) apiExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !exportMu.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "export already in progress"})
		return
	}
	defer exportMu.Unlock()
	var req exportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid export parameters"})
		return
	}
	now := time.Now()
	if req.To == 0 {
		req.To = now.Unix()
	}
	if req.From == 0 {
		if req.To < math.MinInt64+3600 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "time range too large"})
			return
		}
		req.From = req.To - 3600 // default last 1h
	}
	if req.From > req.To {
		req.From, req.To = req.To, req.From
	}
	const maxRange = int64(24 * 3600)
	rangeSeconds := req.To - req.From
	if rangeSeconds < 0 || rangeSeconds > maxRange {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error":          "time range too large",
			"max_range_secs": maxRange,
			"requested_secs": rangeSeconds,
		})
		return
	}
	if err := os.MkdirAll(s.exportsDir(), 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	// 生成新包前先清理超时残留 .tmp 与超配额旧包, 提前释放磁盘余量防 ENOSPC
	if err := pruneExportsDir(s.exportsDir(), now, ""); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	name := fmt.Sprintf("hnc-export-%s-%s.zip", now.Format("20060102-150405"), rand.Text())
	full := filepath.Join(s.exportsDir(), name)
	tmp := full + ".tmp"

	manifest := exportManifest{
		SchemaVersion: exportSchemaVersion,
		GeneratedAt:   now.Unix(),
		GeneratedISO:  now.Format(time.RFC3339),
		HNCVersion:    s.detectHNCVersion(),
		TimeRange: map[string]interface{}{
			"from":     req.From,
			"to":       req.To,
			"from_iso": time.Unix(req.From, 0).Format(time.RFC3339),
			"to_iso":   time.Unix(req.To, 0).Format(time.RFC3339),
		},
		Device: s.gatherDeviceInfo(),
		Tracks: map[string]trackInfo{},
		Notes:  req.Notes,
	}

	zf, err := exportCreateZipFile(tmp)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	abortZip := func(err error) {
		_ = zf.Close()
		_ = os.Remove(tmp)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}

	zw := zip.NewWriter(zf)

	// Track: dpi_state.json (current snapshot)
	tState, err := addSingleFileToZip(zw, filepath.Join(s.hncDir, "run", "dpi_state.json"), "dpi_state.json")
	if err != nil {
		abortZip(err)
		return
	}
	if tState.Included {
		manifest.Tracks["dpi_state"] = tState
	}

	// Track: self_attrib JSONL files in range
	tSelf, err := s.addDailyJSONLToZip(zw, "self_attrib.", "self_attrib/", req.From, req.To)
	if err != nil {
		abortZip(err)
		return
	}
	manifest.Tracks["self_attrib"] = tSelf

	// Track: stats JSONL files (data/dpi_history preferred, fallback run/)
	tStats, err := s.addDailyJSONLToZip(zw, "stats.", "stats/", req.From, req.To)
	if err != nil {
		abortZip(err)
		return
	}
	manifest.Tracks["stats"] = tStats

	// Track: ip_app_map.json
	tIPMap, err := addSingleFileToZip(zw, filepath.Join(s.hncDir, "run", "ip_app_map.json"), "ip_app_map.json")
	if err != nil {
		abortZip(err)
		return
	}
	if tIPMap.Included {
		manifest.Tracks["ip_app_map"] = tIPMap
	}

	// Track: dpi_rules.d/ point-in-time snapshot
	tRules, err := s.addDPIRulesToZip(zw)
	if err != nil {
		abortZip(err)
		return
	}
	manifest.Tracks["dpi_rules"] = tRules

	// manifest.json LAST
	mw, err := zw.Create("manifest.json")
	if err != nil {
		abortZip(err)
		return
	}
	enc := json.NewEncoder(mw)
	enc.SetIndent("", "  ")
	if err := enc.Encode(manifest); err != nil {
		abortZip(err)
		return
	}

	if err := zw.Close(); err != nil {
		abortZip(err)
		return
	}
	if err := zf.Close(); err != nil {
		_ = os.Remove(tmp)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	size, err := publishExport(tmp, full)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	mb, _ := json.Marshal(manifest)
	var mGeneric map[string]interface{}
	_ = json.Unmarshal(mb, &mGeneric)

	writeJSON(w, http.StatusOK, exportResponse{
		Status:      "ok",
		Name:        name,
		SizeBytes:   size,
		DownloadURL: "/api/exports/" + name,
		Manifest:    mGeneric,
	})
}

func openRegularNoFollow(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, nil, syscall.ELOOP
	}
	flags := os.O_RDONLY
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, nil, err
	}
	fInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		_ = f.Close()
		return nil, nil, syscall.ELOOP
	}
	return f, fInfo, nil
}

func sanitizeExportDispositionFilename(name string) (string, bool) {
	if name == "" || len(name) > 160 || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\'' || c == ';' || c == ':' {
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

// addSingleFileToZip copies one file into the zip at the given archive path.
// Missing optional source files or rejected symlinks return Included=false, err=nil; ZIP/IO write errors (e.g. ENOSPC) are strictly propagated.
func addSingleFileToZip(zw *zip.Writer, src, archivePath string) (trackInfo, error) {
	in, info, err := openRegularNoFollow(src)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ELOOP) {
			return trackInfo{Included: false}, nil
		}
		return trackInfo{Included: false}, err
	}
	defer in.Close()
	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return trackInfo{Included: false}, err
	}
	hdr.Name = archivePath
	hdr.Method = zip.Deflate
	out, err := zw.CreateHeader(hdr)
	if err != nil {
		return trackInfo{Included: false}, err
	}
	if _, err := io.Copy(out, in); err != nil {
		return trackInfo{Included: false}, err
	}
	return trackInfo{
		Scope:      "snapshot",
		Included:   true,
		FileCount:  1,
		BytesTotal: info.Size(),
		Files:      []string{archivePath},
	}, nil
}

// 文件名只定位候选日。stats 按 UTC 命名，self_attrib 按本地日命名，
// 都按行内采样秒筛选。沿用持久化目录优先，旧目录只补缺失的文件。
func (s *server) addDailyJSONLToZip(zw *zip.Writer, prefix, archiveDir string, from, to int64) (trackInfo, error) {
	dirs := []string{filepath.Join(s.hncDir, "data", "dpi_history"), filepath.Join(s.hncDir, "data"), filepath.Join(s.hncDir, "run")}
	first, last := time.Unix(from, 0), time.Unix(to, 0)
	if prefix == "self_attrib." {
		dirs = append([]string{selfStudioDir(s.hncDir)}, dirs...)
		// 采集后可能换过时区。只扩大候选日期至 UTC-12 至 UTC+14，
		// 行内时间仍以请求的 Unix 秒为准。
		first, last = first.UTC().Add(-12*time.Hour), last.UTC().Add(14*time.Hour)
	}
	t := trackInfo{Scope: "timestamp"}
	for _, day := range dayFileKeys(first, last) {
		name := prefix + day + ".jsonl"
		for _, dir := range dirs {
			in, size, err := output.OpenHistorySnapshot(filepath.Join(dir, name))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return trackInfo{}, err
			}
			n, skipped, err := addWindowRows(zw, archiveDir+name, in, size, from, to)
			_ = in.Close()
			if err != nil {
				return trackInfo{}, fmt.Errorf("%s: %w", name, err)
			}
			t.SkippedRows += skipped
			if n > 0 {
				t.Files = append(t.Files, name)
				t.BytesTotal += n
			}
			break
		}
	}
	t.FileCount = len(t.Files)
	t.Included = t.FileCount > 0
	return t, nil
}

// 不重编码样本，避免大整数或原始字段发生变化。无有效时间的坏行计入清单，
// 没有命中记录的日期不产生空条目。读写错误则取消整个包。
func addWindowRows(zw *zip.Writer, name string, in io.Reader, size, from, to int64) (int64, int, error) {
	snapshot := &io.LimitedReader{R: in, N: size}
	sc := bufio.NewScanner(snapshot)
	sc.Buffer(make([]byte, 32<<10), output.SelfAttribMaxDailyBytes+1)
	var out io.Writer
	var written int64
	var skipped int
	for sc.Scan() {
		line := sc.Bytes()
		var row struct {
			T *int64 `json:"t"`
		}
		if jsonv2.Unmarshal(line, &row) != nil || row.T == nil {
			skipped++
			continue
		}
		if *row.T < from || *row.T > to {
			continue
		}
		if out == nil {
			var err error
			out, err = zw.Create(name)
			if err != nil {
				return 0, 0, err
			}
		}
		n, err := out.Write(append(line, '\n'))
		if err != nil {
			return 0, 0, err
		}
		written += int64(n)
	}
	if err := sc.Err(); err != nil {
		return 0, 0, err
	}
	if snapshot.N != 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	return written, skipped, nil
}

// addDPIRulesToZip copies data/dpi_rules.d/*.json into the zip.
func (s *server) addDPIRulesToZip(zw *zip.Writer) (trackInfo, error) {
	files := dpiRuleFiles(s.hncDir)
	if len(files) == 0 {
		return trackInfo{Included: false}, nil
	}
	t := trackInfo{Scope: "snapshot"}
	for _, fullPath := range files {
		n := filepath.Base(fullPath)
		sub, err := addSingleFileToZip(zw, fullPath, "dpi_rules.d/"+n)
		if err != nil {
			return trackInfo{Included: false}, err
		}
		if !sub.Included {
			continue
		}
		t.Files = append(t.Files, n)
		t.BytesTotal += sub.BytesTotal
		t.FileCount++
	}
	t.Included = t.FileCount > 0
	sort.Strings(t.Files)
	return t, nil
}

// gatherDeviceInfo reads static ro.* properties from build.prop first (sync.Once),
// falling back to 2s-isolated getprop only for missing keys so exportMu can never deadlock.
func (s *server) gatherDeviceInfo() map[string]string {
	d := map[string]string{
		"arch": runtime.GOARCH,
	}
	getpropTimedOut := false
	for _, p := range []struct {
		key, prop string
	}{
		{"model", "ro.product.model"},
		{"brand", "ro.product.brand"},
		{"android_version", "ro.build.version.release"},
		{"build_id", "ro.build.id"},
	} {
		v := getStaticBuildProp(p.prop)
		if v == "" && !getpropTimedOut {
			var err error
			v, err = getpropCmd(p.prop)
			if errors.Is(err, context.DeadlineExceeded) {
				getpropTimedOut = true
			}
		}
		if v != "" {
			d[p.key] = v
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		d["kernel"] = strings.TrimSpace(string(b))
	}
	return d
}

// detectHNCVersion 统一经 ServerVersion 获取控制面版本(编译期注入优先, 回退 module.prop)。
func (s *server) detectHNCVersion() string {
	if v := s.serverVersion(); v != "" && v != "dev" {
		return v
	}
	for _, p := range []string{
		filepath.Join(s.hncDir, "module.prop"),
		filepath.Join(moduleDir(s.hncDir), "module.prop"),
		"/data/adb/modules/hotspot_net_ctl/module.prop",
		"/data/adb/modules/hotspot_network_control/module.prop",
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if v := propLine(string(b), "version"); v != "" {
			return v
		}
	}
	return s.serverVersion()
}

func (s *server) runGetprop(key string) string {
	if v := getStaticBuildProp(key); v != "" {
		return v
	}
	out, err := getpropCmd(key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// ─── list + download ──────────────────────────────────────────────────

func (s *server) apiExportList(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(s.exportsDir())
	if err != nil && !os.IsNotExist(err) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "无法读取导出目录"})
		return
	}
	type item struct {
		mtime       time.Time
		Name        string `json:"name"`
		Size        int64  `json:"size"`
		Modified    string `json:"modified"`
		DownloadURL string `json:"download_url"`
	}
	out := make([]item, 0, len(entries))
	for _, e := range entries {
		n := e.Name()
		safeName, ok := sanitizeExportDispositionFilename(n)
		if !ok || !isExportArchive(safeName) { // v5.11: 诊断包 hnc-debug-*.tar.gz 也在这里
			continue
		}
		info, err := os.Lstat(filepath.Join(s.exportsDir(), safeName))
		if err != nil && !os.IsNotExist(err) {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "无法读取导出文件信息"})
			return
		}
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, item{
			mtime:       info.ModTime(),
			Name:        safeName,
			Size:        info.Size(),
			Modified:    info.ModTime().Format(time.RFC3339),
			DownloadURL: "/api/exports/" + safeName,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].mtime.Equal(out[j].mtime) {
			return out[i].mtime.After(out[j].mtime)
		}
		return out[i].Name > out[j].Name
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"exports": out})
}

func (s *server) apiExportFile(w http.ResponseWriter, r *http.Request) {
	rawName := strings.TrimPrefix(r.URL.Path, "/api/exports/")
	safeName, ok := sanitizeExportDispositionFilename(rawName)
	if !ok {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	if !isExportArchive(safeName) {
		http.Error(w, "must end in .zip or .tar.gz (or be a hnc-selfcheck-*.txt/.json report)", http.StatusBadRequest)
		return
	}
	path := filepath.Join(s.exportsDir(), safeName)
	f, info, err := openRegularNoFollow(path)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, syscall.ELOOP) {
			http.Error(w, "symlink forbidden", http.StatusForbidden)
			return
		}
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	ctype := "application/zip"
	switch {
	case strings.HasSuffix(safeName, ".tar.gz"):
		ctype = "application/gzip"
	case strings.HasSuffix(safeName, ".txt"): // v5.20 自检报告
		ctype = "text/plain; charset=utf-8"
	case strings.HasSuffix(safeName, ".json"):
		ctype = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+safeName+"\"")
	http.ServeContent(w, r, safeName, info.ModTime(), f)
}

func getpropCmd(key string) (string, error) {
	if exportGetpropExec == nil {
		return "", nil
	}
	out, err := exportGetpropExec(key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// isExportArchive v5.11: /api/exports 可列出/下载的产物 —— 数据导出 .zip 与诊断包 .tar.gz。
// v5.20: + 自检报告 hnc-selfcheck-*.txt / .json(见 selfcheck_api.go)。
func isExportArchive(n string) bool {
	return strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".tar.gz") || isSelfcheckExport(n) || isRulepackExport(n) || isCompatExport(n) || isCaptureRecPcap(n) // v5.29 T5/T4
}
