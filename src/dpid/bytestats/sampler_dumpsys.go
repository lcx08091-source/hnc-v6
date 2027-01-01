// Package bytestats - dumpsys fallback.
//
// Parses `dumpsys netstats detail` output on devices where the eBPF
// path is unavailable. Slower (~200ms fork+exec+parse per sample) and
// the text format is internal-not-stable, but works on basically any
// rooted Android.
//
// Expected format (from real-device probe on Android 16 / ColorOS):
//
//   ident=[{type=0, ratType=...}] uid=10426 set=FOREGROUND tag=0x0
//       NetworkStatsHistory: bucketDuration=7200
//         st=1779444000 rb=8326 rp=55 tb=6977 tp=59 op=0
//         st=1779451200 rb=12000 rp=80 tb=8000 tp=70 op=0
//
// Strategy:
//   1. Run `dumpsys netstats detail`
//   2. Parse line-by-line: each `ident=...uid=N` marks a new section,
//      followed by 1+ NetworkStatsHistory bucket lines (st= rb= rp= tb= tp=).
//   3. Per uid, sum rb (rx_bytes) and tb (tx_bytes) across ALL buckets
//      and only untagged ident/set groups.
//   4. Return cumulative-since-boot counters.

package bytestats

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/safeexec"
)

const (
	dumpsysCmd         = "dumpsys"
	dumpsysArg         = "netstats"
	dumpsysArgDetail   = "detail"
	dumpsysCmdTimeout  = 10 * time.Second
	dumpsysMinInterval = 4 * time.Second // throttle: don't fork faster than this
)

// DumpsysSampler is the fallback ByteSampler. Stateless except for
// rate-limiting bookkeeping.
type DumpsysSampler struct {
	// 归因开关或守护进程关闭时，一并取消当前的子进程。
	lifetime     context.Context
	mu           sync.Mutex
	inFlight     bool
	waitCh       chan struct{}
	lastSampleAt time.Time
	lastResult   map[int]ByteCounts
}

// NewDumpsysSampler does a quick smoke test that `dumpsys netstats`
// runs and produces parseable output. If the command is missing,
// permissions are denied, or output is unparseable, returns an error.
func NewDumpsysSampler() (*DumpsysSampler, error) {
	return newDumpsysSampler(context.Background())
}

func newDumpsysSampler(ctx context.Context) (*DumpsysSampler, error) {
	s := &DumpsysSampler{lifetime: ctx}
	// Smoke test.
	result, err := s.runOnce()
	if err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("dumpsys netstats produced no uid stats — likely permission denied or unexpected format")
	}
	s.lastSampleAt = time.Now()
	s.lastResult = result
	return s, nil
}

func (s *DumpsysSampler) Source() string { return "dumpsys" }

func (s *DumpsysSampler) Close() error { return nil }

// Sample runs dumpsys outside s.mu if enough time has passed since the last call,
// otherwise returns the cached result. Concurrent callers coalesce onto a single
// in-flight subprocess without holding s.mu across fork/exec.
func (s *DumpsysSampler) Sample() (map[int]ByteCounts, error) {
	for {
		s.mu.Lock()
		if !s.lastSampleAt.IsZero() && time.Since(s.lastSampleAt) < dumpsysMinInterval {
			cached := s.lastResult
			s.mu.Unlock()
			return cached, nil
		}
		if s.inFlight {
			ch := s.waitCh
			s.mu.Unlock()
			<-ch
			continue
		}
		s.inFlight = true
		ch := make(chan struct{})
		s.waitCh = ch
		prev := s.lastResult
		s.mu.Unlock()

		result, err := s.runOnce()

		s.mu.Lock()
		s.inFlight = false
		s.waitCh = nil
		close(ch)
		if err != nil {
			s.mu.Unlock()
			return prev, err
		}
		s.lastSampleAt = time.Now()
		s.lastResult = result
		s.mu.Unlock()
		return result, nil
	}
}

// NetstatsHistory 表示当前记录所在的历史段，旧版输出可能没有段头。
type NetstatsHistory uint8

const (
	HistoryUnspecified NetstatsHistory = iota
	HistoryComplete
	HistorySinceBoot
)

// ParseNetstatsHeader 识别去掉首尾空白的标题行。统计段名忽略大小写，
// detail 还允许历史标题大小写混用。未知标题如何结束当前记录由调用方决定。
func ParseNetstatsHeader(line string, foldHistory bool) (section string, history NetstatsHistory) {
	switch strings.ToLower(line) {
	case "dev stats:":
		return "dev", HistoryUnspecified
	case "xt stats:":
		return "xt", HistoryUnspecified
	case "uid stats:":
		return "uid", HistoryUnspecified
	case "uid tag stats:", "uidtag stats:":
		return "uidtag", HistoryUnspecified
	case "complete history:":
		if foldHistory || line == "Complete history:" {
			return "", HistoryComplete
		}
	case "history since boot:":
		if foldHistory || line == "History since boot:" {
			return "", HistorySinceBoot
		}
	}
	return "", HistoryUnspecified
}

// NetstatsKey 保留原始网络身份集合，需要区分网络或卡槽时再解析它。
type NetstatsKey struct {
	Ident    string
	UID      int
	Set, Tag string
}

var netstatsKeyRE = regexp.MustCompile(`^\s+uid=(-?\d+)\s+set=(\S+)\s+tag=(\S+)`)

// ParseNetstatsKey 解析 ident=[{...}] uid=N set=FOREGROUND tag=0x0。
func ParseNetstatsKey(line string) (NetstatsKey, bool) {
	body, ok := strings.CutPrefix(line, "ident=[")
	if !ok {
		return NetstatsKey{}, false
	}
	// SSID 和尾部字段都可能带 ]。从右向左找第一个后续字段合法的分隔符。
	for end := strings.LastIndexByte(body, ']'); end >= 0; end = strings.LastIndexByte(body[:end], ']') {
		m := netstatsKeyRE.FindStringSubmatch(body[end+1:])
		if m == nil {
			continue
		}
		uid, err := strconv.Atoi(m[1])
		if err != nil {
			return NetstatsKey{}, false
		}
		return NetstatsKey{Ident: body[:end], UID: uid, Set: m[2], Tag: m[3]}, true
	}
	return NetstatsKey{}, false
}

// UIDCounterSet 只接受系统的普通前后台集合。VPN 调试桶是流量的副本。
func UIDCounterSet(set string) (foreground, valid bool) {
	switch strings.ToUpper(set) {
	case "DEFAULT", "0":
		return false, true
	case "FOREGROUND", "1":
		return true, true
	default:
		return false, false
	}
}

// NetstatsBucket 保留一个时间桶的起点和收发字节数，供本机计量和归因共用。
type NetstatsBucket struct {
	St     int64 // 秒
	Rx, Tx uint64
}

// Android 的字节计数是非负 long。允许缺列，出现的列必须是完整、唯一的十进制数。
func ParseNetstatsBucket(line string) (NetstatsBucket, bool) {
	var b NetstatsBucket
	var seenSt, seenRx, seenTx bool
	for field := range strings.FieldsSeq(line) {
		name, raw, _ := strings.Cut(field, "=")
		if name != "st" && name != "rb" && name != "tb" {
			continue
		}
		n, err := strconv.ParseUint(raw, 10, 63)
		if err != nil {
			return NetstatsBucket{}, false
		}
		switch name {
		case "st":
			if seenSt {
				return NetstatsBucket{}, false
			}
			b.St, seenSt = int64(n), true
		case "rb":
			if seenRx {
				return NetstatsBucket{}, false
			}
			b.Rx, seenRx = n, true
		case "tb":
			if seenTx {
				return NetstatsBucket{}, false
			}
			b.Tx, seenTx = n, true
		}
	}
	if b.St > 100000000000 { // 个别旧版本 st 是毫秒
		b.St /= 1000
	}
	return b, seenSt
}

// runOnce executes dumpsys netstats detail and parses the per-uid totals.
func (s *DumpsysSampler) runOnce() (map[int]ByteCounts, error) {
	parent := s.lifetime
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, dumpsysCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, dumpsysCmd, dumpsysArg, dumpsysArgDetail)
	// 完整保留宿主环境变量(BOOTCLASSPATH / SYSTEMSERVERCLASSPATH / ANDROID_*), 严禁清空。
	cmd.Env = os.Environ()
	safeexec.Harden(cmd, 2*time.Second)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("dumpsys exec: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = out.Close() })
	defer stop()
	totals, readErr := parseNetstats(out)
	if readErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil {
		return nil, fmt.Errorf("dumpsys exec: %w", waitErr)
	}
	return totals, nil
}

// 流式读取并设置总量及单行上限，不能将截断的流量数据当作成功样本。
const netstatsMaxBytes = 32 << 20

func parseNetstats(r io.Reader) (map[int]ByteCounts, error) {
	input := &io.LimitedReader{R: r, N: netstatsMaxBytes + 1}
	totals := make(map[int]ByteCounts, 256)
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)

	currentUID := -1
	// 老版本可能直接从 ident 开始。
	inUID := true
	var history, selected NetstatsHistory
	var sectionBytes uint64

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasSuffix(line, ":") {
			currentUID = -1
			sec, title := ParseNetstatsHeader(line, true)
			if sec != "" {
				inUID, history = sec == "uid", HistoryUnspecified
			} else if title != HistoryUnspecified {
				history = title
			}
			// 仅开机累计按枚举顺序取较高优先级，开机段优先于完整段和无段头记录。
			if inUID && history > selected {
				selected = history
				clear(totals)
				sectionBytes = 0
			}
			continue
		}
		if !inUID || history != selected {
			continue
		}
		if strings.HasPrefix(line, "ident=") {
			// 即便新头损坏，也不能将其计数续到前一个 UID。
			currentUID = -1
			key, ok := ParseNetstatsKey(line)
			if !ok || key.UID < 0 {
				continue
			}
			if _, ok := UIDCounterSet(key.Set); !ok {
				continue
			}
			// 非零 tag 是 UID 总量中的子集，叠加会重复计量。
			if n, err := strconv.ParseUint(key.Tag, 0, 64); err != nil || n != 0 {
				continue
			}
			currentUID = key.UID
			continue
		}

		if currentUID < 0 || !strings.HasPrefix(line, "st=") {
			continue
		}
		b, ok := ParseNetstatsBucket(line)
		if !ok || b.Rx+b.Tx > math.MaxInt64-sectionBytes {
			return nil, fmt.Errorf("UID %d 的系统统计计数无效或溢出", currentUID)
		}
		sectionBytes += b.Rx + b.Tx
		c := totals[currentUID]
		c.RxBytes += b.Rx
		c.TxBytes += b.Tx
		totals[currentUID] = c
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("dumpsys output scan: %w", err)
	}
	if input.N == 0 {
		return nil, fmt.Errorf("dumpsys netstats 超出读取上限")
	}
	return totals, nil
}
