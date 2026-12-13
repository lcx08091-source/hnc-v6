// online_minutes.go — v5.30 T1a: 在线时长按分钟累计。
//
// 旧做法(v5.25 起): 热点开着时每 ~55 分钟采样一次, 此刻在线的设备各写一行
// {"t","day","mac"}, httpd 一行算 1 小时 → 刚连上 5 分钟、正好赶上采样的
// 设备显示「今日在线 1 小时」(用户截图实锤)。
//
// 新做法:
//   - 每 onlineSampleEvery(5 分钟)采样一次(进程内读 devices.json, 不起 sh;
//     只在 handleActive 确认热点开着时调用), 在内存里按 (day, mac) 累加分钟;
//     本次记的分钟数 = 距上次采样的间隔(上限 onlineCreditMaxMin, 首次 5 分钟),
//     Doze 把主循环拉长到 3 分钟一轮时不会少记; 跨零点的间隔按零点拆到两天。
//   - 每 onlineFlushEvery(~55 分钟)或跨日时落盘, 一台设备一行
//     {"t","day","mac","m":<分钟>} —— 文件增长与旧版同量级。
//   - 看门狗收到 SIGTERM 正常退出时(main → onExit)停 M4 写者并把未落盘的分钟写掉。
//
// 读侧(httpd onlineMinutesByMAC): 有 m 按 m 算, 旧行没有 m 按 60 算。
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"hnc.io/dpid/runfs"
)

const (
	// onlineSampleEvery 采样间隔; 单次采样(且是本进程第一次)记这么多分钟。
	onlineSampleEvery = 5 * time.Minute
	// onlineFlushEvery 落盘间隔(与旧版 3300 秒采样同节拍 → 文件行数同量级)。
	onlineFlushEvery = 3300 * time.Second
	// onlineCreditMaxMin 单次采样最多记的分钟数。两次采样间隔被拉长(热点关过、
	// 进程被冻结)时不把整段空档都算成在线。
	onlineCreditMaxMin = 10
	// onlineHoursMaxBytes run/online_hours.jsonl 大小上限(512 KiB), 超限自动保留最近一半完整行, 防撑爆 32M tmpfs。
	onlineHoursMaxBytes = 512 << 10
)

type onlineKey struct{ day, mac string }

// onlineAccum 在线分钟累加器。只在主循环 goroutine 串行使用(onExit 在主循环
// 返回之后调用), 不需要锁。
type onlineAccum struct {
	file    string                // run/online_hours.jsonl
	devices string                // data/devices.json
	clockOK func(time.Time) bool  // 时钟可信才采样(否则 day 会是 1970 之类)
	pending map[onlineKey]int     // 还没落盘的分钟
	last    time.Time             // 上次采样
	flushed time.Time             // 上次落盘(首次采样时置为采样时刻)
	failLog func(string, ...any)  // 落盘失败记日志
	readDev func() ([]byte, bool) // 读 devices.json(测试可替换)
}

func newOnlineAccum(file, devices string) *onlineAccum {
	a := &onlineAccum{
		file:    file,
		devices: devices,
		clockOK: clockSaneNow,
		pending: map[onlineKey]int{},
		failLog: logf,
	}
	a.readDev = func() ([]byte, bool) {
		if err := checkOnlineParent(a.devices); err != nil {
			return nil, false
		}
		st, err := os.Lstat(a.devices)
		if err != nil || !runfs.ValidRegular(st) {
			return nil, false
		}
		// 和看门狗其他设备表读取使用相同预算。采样期间换代的文件留待下轮。
		b, err := readWDFile(a.devices, 16<<20)
		if err != nil || !runfs.StillSource(a.devices, st) {
			return nil, false
		}
		return b, true
	}
	return a
}

// onlineAcc 生产实例; budget_test / online_minutes_test 换成临时目录里的实例。
var onlineAcc = newOnlineAccum(onlineHoursFile, dataDir+"/devices.json")

// roundMin 时长 → 分钟(四舍五入)。
func roundMin(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int((d + 30*time.Second) / time.Minute)
}

// creditSplit 本次采样该记的分钟, 按日拆分: 区间 [now-credit, now] 跨零点时
// 零点前的部分记到前一天。返回 day → 分钟。
func creditSplit(now time.Time, credit time.Duration) map[string]int {
	total := roundMin(credit)
	out := map[string]int{}
	if total <= 0 {
		return out
	}
	from := now.Add(-credit)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	if from.Before(midnight) {
		before := roundMin(midnight.Sub(from))
		if before > total {
			before = total
		}
		if before > 0 {
			out[from.Format("20060102")] += before
		}
		total -= before
	}
	if total > 0 {
		out[now.Format("20060102")] += total
	}
	return out
}

// sample 到点(距上次 ≥ onlineSampleEvery)则采样一次; 顺带判断该不该落盘。
func (a *onlineAccum) sample(now time.Time) {
	if !a.clockOK(now) {
		return
	}
	var since time.Duration
	if !a.last.IsZero() {
		since = now.Sub(a.last)
		if since < 0 {
			// 时钟回拨: 重置采样基线不记账, 绝不白送 5 分钟。
			a.last = now
			return
		}
		if since < onlineSampleEvery {
			return
		}
	}
	credit := onlineSampleEvery
	if !a.last.IsZero() && since > 0 {
		credit = since
	}
	if max := time.Duration(onlineCreditMaxMin) * time.Minute; credit > max {
		credit = max
	}
	a.last = now
	if a.flushed.IsZero() {
		a.flushed = now
	}
	if b, ok := a.readDev(); ok {
		if macs := onlineMACs(b, now.Unix()); len(macs) > 0 {
			split := creditSplit(now, credit)
			for _, mac := range macs {
				for day, m := range split {
					a.pending[onlineKey{day, mac}] += m
				}
			}
		}
	}
	if a.flushDue(now) {
		a.flush(now)
	}
}

// flushDue 距上次落盘 ≥ onlineFlushEvery, 或累加器里有不是今天的分钟(跨日)。
func (a *onlineAccum) flushDue(now time.Time) bool {
	if len(a.pending) == 0 {
		return false
	}
	if now.Sub(a.flushed) >= onlineFlushEvery || now.Sub(a.flushed) < 0 {
		return true
	}
	today := now.Format("20060102")
	for k := range a.pending {
		if k.day != today {
			return true
		}
	}
	return false
}

// flush 把累加的分钟追加写进 online_hours.jsonl(一台设备一天一行), 清空累加器。
// 写失败时保留累加器且不推进 a.flushed, 下次再试。
func (a *onlineAccum) flush(now time.Time) {
	if len(a.pending) == 0 {
		a.flushed = now
		return
	}
	keys := make([]onlineKey, 0, len(a.pending))
	for k, m := range a.pending {
		if m > 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		a.pending = map[onlineKey]int{}
		a.flushed = now
		return
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].day != keys[j].day {
			return keys[i].day < keys[j].day
		}
		return keys[i].mac < keys[j].mac
	})
	var buf bytes.Buffer
	for _, k := range keys {
		fmt.Fprintf(&buf, "{\"t\":%d,\"day\":\"%s\",\"mac\":\"%s\",\"m\":%d}\n", now.Unix(), k.day, k.mac, a.pending[k])
	}
	if err := appendCappedLines(a.file, buf.Bytes(), onlineHoursMaxBytes); err != nil {
		a.failLog("online minutes flush: %v", err)
		return
	}
	a.pending = map[onlineKey]int{}
	a.flushed = now
}

// run/ 和 data/ 只能是本实例实际使用的目录，不经挂在旧目录名下的符号链接读写。
func checkOnlineParent(path string) error {
	st, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("unsafe online statistics directory")
	}
	return nil
}

// 从尾部取完整行。多看前一字节，以免恰好从行首裁剪时又跳过一行。
func completeLineSuffix(rows []byte, limit int64) []byte {
	if int64(len(rows)) <= limit {
		return rows
	}
	rows = rows[int64(len(rows))-limit-1:]
	i := bytes.IndexByte(rows, '\n')
	if i < 0 {
		return nil
	}
	return rows[i+1:]
}

// appendCappedLines 将低频分钟批次一次提交，避免短写后重试时同一分钟重复记账。
// 两个调用方分别由看门狗主循环和 m4WriteMu 保证单写者。
func appendCappedLines(path string, extra []byte, maxBytes int64) error {
	if len(extra) == 0 {
		return nil
	}
	if maxBytes <= 0 || extra[len(extra)-1] != '\n' {
		return errors.New("invalid log batch or capacity")
	}
	cropped := int64(len(extra)) > maxBytes
	extra = completeLineSuffix(extra, maxBytes)
	if len(extra) == 0 {
		return errors.New("latest log record exceeds capacity")
	}
	if err := checkOnlineParent(path); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return wdWriteAtomic(path, extra, 0644)
	}
	if err != nil {
		return err
	}
	remaining := maxBytes - int64(len(extra))
	keep := remaining
	if cropped {
		// 新批次已经裁掉较早记录，保留连续的最新记录，不把更早历史填回去。
		keep = 0
	} else if st.Size() > remaining {
		keep = min(remaining, maxBytes/2)
	}
	raw, err := runfs.ReadRegularTail(path, st, keep+1)
	if err != nil {
		return err
	}
	tail := completeLineSuffix(raw, keep)
	if len(tail) > 0 && tail[len(tail)-1] != '\n' {
		// 历史 JSONL 的完整末条允许没有换行；中断留下的残行不可拼入下一条。
		start := bytes.LastIndexByte(tail, '\n') + 1
		last := bytes.TrimSpace(tail[start:])
		if len(last) > 0 && last[0] == '{' && json.Valid(last) {
			tail = completeLineSuffix(append(tail, '\n'), remaining)
		} else {
			tail = tail[:start]
		}
	}
	merged := append(tail, extra...)
	if !runfs.StillSource(path, st) {
		return errors.New("log changed before replacement")
	}
	return wdWriteAtomic(path, merged, st.Mode().Perm()&0644)
}

// 高频 M4 诊断日志只读末字节并原位追加，超限或上次短写才走完整行原子整理。
func appendCappedLogLine(path string, extra []byte, maxBytes int64) (err error) {
	if len(extra) == 0 || int64(len(extra)) > maxBytes || extra[len(extra)-1] != '\n' {
		return appendCappedLines(path, extra, maxBytes)
	}
	if err := checkOnlineParent(path); err != nil {
		return err
	}
	f, err := openWDLog(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	var last [1]byte
	if st.Size() > 0 {
		if _, err := f.ReadAt(last[:], st.Size()-1); err != nil {
			return err
		}
	}
	if !runfs.StillSource(path, st) {
		return errors.New("log changed before append")
	}
	if st.Size() > maxBytes-int64(len(extra)) || st.Size() > 0 && last[0] != '\n' {
		return appendCappedLines(path, extra, maxBytes)
	}
	_, err = f.Write(extra)
	return err
}

// hotspotDown 热点关闭时调用: 先落盘已累计分钟, 再重置采样基线 a.last,
// 避免热点重开后把关热点期间的空档计入在线时长。
func (a *onlineAccum) hotspotDown(now time.Time) {
	a.flush(now)
	a.last = time.Time{}
}

// onExit 看门狗正常退出(SIGTERM → mainLoop 返回)时调用: 优雅回收 M4 订阅协程并把未落盘的分钟写掉。
func onExit() {
	if m4Writer != nil {
		m4Writer.hotspotDown()
	}
	onlineAcc.flush(nowFn())
}
