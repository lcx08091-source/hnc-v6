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
	"os"
	"os/exec"
	"regexp"
	"strconv"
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
	s := &DumpsysSampler{}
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

// uidRE matches the per-section header line:
//
//	ident=[{...}] uid=N set=FOREGROUND tag=0x0
var uidRE = regexp.MustCompile(`uid=(-?\d+)\s+set=`)

// bucketRE matches a single history bucket line:
//
//	st=1779444000 rb=8326 rp=55 tb=6977 tp=59 op=0
//
// We only need rb and tb. Numbers are unsigned 64-bit.
var bucketRE = regexp.MustCompile(`st=\d+\s+rb=(\d+)\s+rp=\d+\s+tb=(\d+)`)

// runOnce executes dumpsys netstats detail and parses the per-uid totals.
func (s *DumpsysSampler) runOnce() (map[int]ByteCounts, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dumpsysCmdTimeout)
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

var tagRE = regexp.MustCompile(`(?:^|\s)tag=(\S+)`)

func parseNetstats(r io.Reader) (map[int]ByteCounts, error) {
	input := &io.LimitedReader{R: r, N: netstatsMaxBytes + 1}
	totals := make(map[int]ByteCounts, 256)
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)

	currentUID := -1
	uidActive := false

	for scanner.Scan() {
		line := scanner.Text()

		// Section header line — switch current uid.
		if m := uidRE.FindStringSubmatch(line); m != nil {
			uid, err := strconv.Atoi(m[1])
			if err != nil {
				uidActive = false
				continue
			}
			// Filter out -1, -5 etc (Android special uids).
			if uid < 0 {
				uidActive = false
				continue
			}
			// 非零 tag 是 UID 总量中的子集，叠加会重复计量。
			if tag := tagRE.FindStringSubmatch(line); tag != nil {
				n, err := strconv.ParseUint(tag[1], 0, 64)
				if err != nil || n != 0 {
					uidActive = false
					continue
				}
			}
			currentUID = uid
			uidActive = true
			continue
		}

		// Bucket data line — accumulate into current uid.
		if !uidActive {
			continue
		}
		if m := bucketRE.FindStringSubmatch(line); m != nil {
			rb, err1 := strconv.ParseUint(m[1], 10, 64)
			tb, err2 := strconv.ParseUint(m[2], 10, 64)
			if err1 != nil || err2 != nil {
				continue
			}
			c := totals[currentUID]
			c.RxBytes += rb
			c.TxBytes += tb
			totals[currentUID] = c
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("dumpsys output scan: %w", err)
	}
	if input.N == 0 {
		return nil, fmt.Errorf("dumpsys netstats 超出读取上限")
	}
	return totals, nil
}
