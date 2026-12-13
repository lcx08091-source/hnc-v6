// self_fg_truth.go — v5.24 T2 本机前台真值采集。
//
// 干什么: 本机开着「本机流量归因」时, 每 10 秒读一次当前前台 App 的包名,
// 只在前台变化时往 data/self_studio/self_fg.YYYYMMDD.jsonl 追加一行「这个时刻, 前台是某个包」。
// 这是 v5.25 前台评估(HMM 那套)要用的真值 —— v5.24 只采集, 不拿它评估。
//
// 边界(工作文档 §2):
//   - 只采本机自己, 不碰热点客户端设备。
//   - 只存 时间 + 包名 + 取数方式; 不存窗口标题、界面内容、截图。
//   - 只写本机 data/self_studio/ 下, 7 天过期, 不上传。
//   - 不改变任何识别 / 限速 / 封锁行为; 本文件是纯采集旁路。
//
// 资源(§2.3 + §7):
//   - 仅当 run/activity.json 的 screen_known && screen_on 时才探测(熄屏不跑),
//     且仅当 run/self_capture.enabled 存在时才跑(和本机抓包同一个开关)。
//   - dumpsys 很慢且可能卡死: 每个命令 2 秒超时 + hardenCmd(防僵尸)。
//   - ColorOS / Android 16 的 dumpsys 输出格式和原生不同: 解析宽松, 失败记
//     source:"none" 并降级, 绝不 panic。
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

const (
	// selfFGInterval 探测间隔: 10 秒起步; 前台一直没变就逐步放慢到 selfFGMaxInterval,
	// 一变化立即回到 10 秒(v5.25 省电: 每次探测都要 fork 一次 dumpsys)。
	selfFGInterval    = 10 * time.Second
	selfFGMaxInterval = 60 * time.Second
	// selfFGCmdTimeout 单条 dumpsys 命令的超时(§7.2: dumpsys 可能卡住)。
	selfFGCmdTimeout = 2 * time.Second
	// selfFGRetainDays 前台真值保留天数, 与样本一致(§2.2)。
	selfFGRetainDays = 7
	// selfFGMaxDayBytes 单日硬上限 1 MiB, 超限后停止当日追加(死定律四: 防写爆存储)。
	selfFGMaxDayBytes = 1 << 20
	// selfFGFileMode data/self_studio/ 下私有, 不放全局可读。
	selfFGFileMode = os.FileMode(0o640)
)

// selfStudioDir 本机自训工坊统一落盘目录(<hncDir>/data/self_studio)。
func selfStudioDir(hncDir string) string {
	return filepath.Join(hncDir, "data", "self_studio")
}

// ensureSelfStudioDir 确保 <hncDir>/data/self_studio 存在(0755)。
func ensureSelfStudioDir(hncDir string) (string, error) {
	dir := selfStudioDir(hncDir)
	return dir, os.MkdirAll(dir, 0o755)
}

// selfStudioScanDirs 读取/清理优先级目录: 先 data/self_studio/, 后回退兼容旧 run/。
func selfStudioScanDirs(hncDir string) []string {
	return []string{
		selfStudioDir(hncDir),
		filepath.Join(hncDir, "run"),
	}
}

// selfFGRecord 是落到 jsonl 的一行(字段名固定, 见工作文档 T2)。
type selfFGRecord struct {
	Ts     int64  `json:"ts"`
	Pkg    string `json:"pkg"`
	Source string `json:"source"` // activities | window | none
}

// fgPkgRe 从 dumpsys 行里取包名: 形如 "com.ss.android.ugc.aweme/..."。
// 要求至少一个 "." 分隔的多段标识符后紧跟 "/"(组件分隔符), 避免误抓到别的词。
var fgPkgRe = regexp.MustCompile(`([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/`)

// fgTruthLoop 后台循环, 由 main.go 启动一次。
// 与 self_capture.enabled 同开合同关; 熄屏不探测。
func (s *server) fgTruthLoop(stop <-chan struct{}) {
	var lastPkg string
	iv := selfFGInterval
	for {
		t := time.NewTimer(iv)
		select {
		case <-stop:
			t.Stop()
			return
		case <-activityChanged():
			// 亮屏 / 熄屏等变化: 回到 10 秒节奏, 马上看一眼
			t.Stop()
			iv = selfFGInterval
			continue
		case <-t.C:
		}
		now := time.Now()
		// 两道门: 本机抓包开关 + 明确亮屏。任一不满足就跳过这一轮。
		if !selfFGEnabled(s.hncDir) || !screenOnNow() {
			iv = selfFGMaxInterval
			continue
		}
		pkg, src := readForegroundPkg(runDumpsysCmd)
		if pkg == "" || pkg == lastPkg {
			// 没取到(格式不认)或前台没变: 逐步放慢, 最多 60 秒一次
			if iv *= 2; iv > selfFGMaxInterval {
				iv = selfFGMaxInterval
			}
			continue
		}
		rec := selfFGRecord{Ts: now.Unix(), Pkg: pkg, Source: src}
		if err := appendSelfFG(s.hncDir, now, rec); err != nil {
			// 仅在下一次实际取到前台包名时重试，不缓存失败时的探测结果。
			iv = selfFGMaxInterval
			continue
		}
		lastPkg = pkg
		iv = selfFGInterval
		sweepSelfFG(s.hncDir, now)
	}
}

// selfFGEnabled 本机抓包开关是否打开(和 dpid self_capture 同一个标志文件)。
func selfFGEnabled(hncDir string) bool {
	_, err := output.HistoryFileInfo(filepath.Join(hncDir, "run", "self_capture.enabled"))
	return err == nil
}

// screenOnNow 从 run/activity.json 读亮屏状态。
// 仅当 screen_known && screen_on 才返回 true —— 状态未知按「不确定」处理, 不探测。
func screenOnNow() bool {
	a := activityNow()
	return a.ScreenKnown && a.ScreenOn
}

// dumpsysRunner 是取 dumpsys 输出的可注入函数(单测替换)。
type dumpsysRunner func(args ...string) (string, bool)

// runDumpsysCmd 用 dumpsysScanArgs(找系统 dumpsys 路径 + hardenCmd + 2s 超时)执行,
// 读到第一条含前台关键字的行就杀掉进程, 只返回这一行 —— 解析函数照样适用。
// 不整份读完: dumpsys activity / window 全量输出可达数 MB, 每 10 秒一次会明显耗电。
func runDumpsysCmd(args ...string) (string, bool) {
	keys := []string{"topResumedActivity", "mResumedActivity"}
	if len(args) > 0 && args[0] == "window" {
		keys = []string{"mCurrentFocus", "mFocusedApp"}
	}
	out, err := dumpsysScanArgs(args, keys, selfFGCmdTimeout)
	if err != nil || out == "" {
		return "", false
	}
	return out, true
}

// readForegroundPkg 依次尝试两种取数方式, 第一个成功即用(§T2)。
// 全程解析宽松, 任何异常都返回 ("", "none"), 不 panic。
func readForegroundPkg(run dumpsysRunner) (pkg, source string) {
	if out, ok := run("activity", "activities"); ok {
		if p := parseFGActivities(out); p != "" {
			return p, "activities"
		}
	}
	if out, ok := run("window"); ok {
		if p := parseFGWindow(out); p != "" {
			return p, "window"
		}
	}
	return "", "none"
}

// parseFGActivities 从 `dumpsys activity activities` 取前台包名:
// 找含 topResumedActivity 或 mResumedActivity 的第一行, 再用 fgPkgRe 抓包名。
func parseFGActivities(out string) string {
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024) // dumpsys 单行可能很长
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "topResumedActivity") || strings.Contains(line, "mResumedActivity") {
			if p := firstPkg(line); p != "" {
				return p
			}
		}
	}
	return ""
}

// parseFGWindow 从 `dumpsys window` 取前台包名:
// 找含 mCurrentFocus 或 mFocusedApp 的第一行, 再用 fgPkgRe 抓包名。
func parseFGWindow(out string) string {
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "mCurrentFocus") || strings.Contains(line, "mFocusedApp") {
			if p := firstPkg(line); p != "" {
				return p
			}
		}
	}
	return ""
}

// firstPkg 取一行里第一个形如 "com.x.y/" 的包名。没有则返回 ""。
func firstPkg(line string) string {
	m := fgPkgRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// selfFGPath 当天前台真值文件路径(统一写入 data/self_studio/)。
func selfFGPath(hncDir string, t time.Time) string {
	return filepath.Join(selfStudioDir(hncDir), "self_fg."+t.Local().Format("20060102")+".jsonl")
}

// appendSelfFG 追加一行(文件不存在则创建, 单日上限 1 MiB 超限停止当日追加)。
// 失败只返回 err, 不影响循环。
func appendSelfFG(hncDir string, t time.Time, rec selfFGRecord) error {
	if rec.Ts <= 0 || strings.TrimSpace(rec.Pkg) == "" {
		return os.ErrInvalid
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > selfFGMaxDayBytes {
		return nil
	}
	path := selfFGPath(hncDir, t)
	before, err := output.HistoryFileInfo(path)
	flags := os.O_APPEND | os.O_RDWR | syscall.O_NONBLOCK | syscall.O_NOFOLLOW
	if os.IsNotExist(err) {
		if _, err = ensureSelfStudioDir(hncDir); err != nil {
			return err
		}
		flags |= os.O_CREATE | os.O_EXCL
	} else if err != nil {
		return err
	}
	f, err := os.OpenFile(path, flags, selfFGFileMode)
	if err != nil {
		return err
	}
	defer f.Close()
	unlock, err := output.LockLabelSamples(f, false)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	current, err := output.HistoryFileInfo(path)
	if err != nil {
		return err
	}
	if !os.SameFile(st, current) || before != nil && !os.SameFile(before, st) {
		return os.ErrInvalid
	}
	// 最多读取原文件尾部一个字节，兼容末条 JSON 尚无换行的旧文件。
	size := st.Size()
	if size >= selfFGMaxDayBytes {
		return nil
	}
	if size > 0 {
		var last [1]byte
		if _, err = f.ReadAt(last[:], size-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			b = append([]byte{'\n'}, b...)
		}
	}
	if size+int64(len(b)) > selfFGMaxDayBytes {
		return nil
	}
	n, err := f.Write(b)
	if err == nil && n < len(b) {
		err = io.ErrShortWrite
	}
	// 与标签写者共用短期锁。磁盘满时只清理本次尚未完成的尾部。
	if err != nil && n > 0 {
		return errors.Join(err, f.Truncate(size))
	}
	return err
}

// sweepSelfFG 删除 7 天前的 self_fg.*.jsonl(同时覆盖 data/self_studio/ 与旧版 run/)。
// 只删自己前缀 + 标准日期名的文件, 绝不碰别人的东西。读目录失败 / 删除失败都静默。
func sweepSelfFG(hncDir string, now time.Time) {
	cutoff := tzlocal.CivilDate(now.Local(), -selfFGRetainDays).Format("20060102")
	for _, dir := range selfStudioScanDirs(hncDir) {
		sweepSelfFGDir(dir, cutoff)
	}
}

func sweepSelfFGDir(dir, cutoff string) {
	if err := backupDirCheck(dir, false); err != nil {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(name, "self_fg.") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		day := strings.TrimSuffix(strings.TrimPrefix(name, "self_fg."), ".jsonl")
		if day >= cutoff || !validSampleDate(day) {
			continue
		}
		before, err := output.HistoryFileInfo(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		// 相对已打开的目录清理。目录改名、目标换代或出现链接都保留文件。
		current, err := root.Lstat(name)
		if err == nil && runfs.ValidRegular(current) && sameStatusFile(before, current) {
			_ = root.Remove(name)
		}
	}
}

// readSelfFGRecordsForDay 优先读取 data/self_studio/self_fg.<day>.jsonl, 并兼容合并旧版 run/ 残留。
func readSelfFGRecordsForDay(hncDir, day string) []selfFGRecord {
	return new(evalHistory).foregroundDay(hncDir, day)
}

func (h *evalHistory) foregroundDay(hncDir, day string) []selfFGRecord {
	if !validSampleDate(day) {
		h.mark("invalid_record")
		return nil
	}
	seen := map[selfFGRecord]bool{}
	var out []selfFGRecord
	// 现行写者每日上限 1 MiB，旧日表预留四倍空间，合并时保留时间顺序并去重。
	for _, dir := range selfStudioScanDirs(hncDir) {
		path := filepath.Join(dir, "self_fg."+day+".jsonl")
		var rows []selfFGRecord
		_, ok := h.scan(path, 4*selfFGMaxDayBytes, func(line []byte) bool {
			var rec selfFGRecord
			if json.Unmarshal(line, &rec) != nil || strings.TrimSpace(rec.Pkg) == "" || rec.Ts <= 0 {
				h.mark("invalid_record")
				return true
			}
			rows = append(rows, rec)
			return true
		})
		if !ok {
			continue
		}
		for _, rec := range rows {
			if !seen[rec] {
				seen[rec] = true
				out = append(out, rec)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Ts < out[j].Ts })
	return out
}

// selfFGSummary 是识别自评页面请求窗口内的前台辅助证据。
type selfFGSummary struct {
	HistoryStatus string `json:"history_status,omitempty"`
	HistoryReason string `json:"history_reason,omitempty"`
	Switches24h   int    `json:"switches_24h"`
	LastPkg       string `json:"last_pkg"`
	LastTs        int64  `json:"last_ts"`
	Source        string `json:"source"`
}

func summarizeSelfFG(hncDir string, now time.Time) selfFGSummary {
	var sum selfFGSummary
	var history evalHistory
	sum.Source = "none"
	cutoff := now.Add(-24 * time.Hour)
	// 连续 24 小时可能横跨三个日期文件。按墙钟日期选文件，再按时间戳筛选。
	for _, day := range evalDates(cutoff.Unix(), now) {
		for _, rec := range history.foregroundDay(hncDir, day) {
			if rec.Ts < cutoff.Unix() || rec.Ts > now.Unix() {
				continue
			}
			sum.Switches24h++
			if rec.Ts >= sum.LastTs {
				sum.LastTs, sum.LastPkg, sum.Source = rec.Ts, rec.Pkg, rec.Source
			}
		}
	}
	sum.HistoryStatus, sum.HistoryReason = history.status(sum.Switches24h), history.reason
	return sum
}
