package output

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 首行的起止秒都在影响范围内。旧版只记录采样结束时刻。
type historyMarker struct {
	from, through int64
	legacy        bool
	priorInode    uint64
}

var errInvalidHistoryMarker = errors.New("历史写入提示无效")

func readHistoryMarker(path string) (historyMarker, error) {
	f, n, err := OpenHistorySnapshot(path)
	if os.IsNotExist(err) {
		return historyMarker{}, nil
	}
	if err != nil {
		return historyMarker{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, min(n, 128)))
	if err != nil {
		return historyMarker{}, err
	}
	line, rest, _ := strings.Cut(string(b), "\n")
	text, tail, _ := strings.Cut(line, ": ")
	first, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return historyMarker{}, errInvalidHistoryMarker
	}
	m := historyMarker{from: first.Unix(), through: first.Unix()}
	value, ok := strings.CutPrefix(tail, "through=")
	if !ok {
		m.legacy = true
		return m, nil
	}
	last, err := time.Parse(time.RFC3339, value)
	if err != nil || last.Before(first) {
		return historyMarker{}, errInvalidHistoryMarker
	}
	m.through = last.Unix()
	if value, ok := strings.CutPrefix(rest, "unstaged_after="); ok {
		inode, _, _ := strings.Cut(value, "\n")
		m.priorInode, err = strconv.ParseUint(inode, 10, 64)
		if err != nil {
			return historyMarker{}, errInvalidHistoryMarker
		}
	}
	return m, nil
}

// HistoryCoverage 供同一次读账或告警扫描的多个窗口共用，不重复打开待补文件。
type HistoryCoverage struct {
	gaps, legacy [][2]int64
	invalid      bool
}

func (g historyGapLog) coverage() HistoryCoverage {
	if g.Blocked != nil {
		g.Events = append(g.Events, *g.Blocked)
	}
	return HistoryCoverage{gaps: g.Events, legacy: g.Ends}
}

// ReadHistoryCoverage 先读临时提示，最后读永久缺口。写者先转存缺口再撤提示。
func ReadHistoryCoverage(dir string) (HistoryCoverage, error) {
	var c HistoryCoverage
	for _, name := range []string{"stats.write_err", "stats.pending"} {
		m, err := readHistoryMarker(filepath.Join(dir, name))
		// 只有旧版写入提示使用单个时间点。待补缺少终点时不能推断影响范围。
		if errors.Is(err, errInvalidHistoryMarker) || name == "stats.pending" && m.legacy {
			c.invalid = true
			continue
		}
		if err != nil {
			return HistoryCoverage{}, err
		}
		if m.legacy {
			c.legacy = append(c.legacy, [2]int64{m.from, m.through})
		} else if m != (historyMarker{}) {
			c.gaps = append(c.gaps, [2]int64{m.from, m.through})
		}
	}
	gaps, _, err := historyGaps(filepath.Join(dir, "stats.gaps"))
	if err != nil {
		return HistoryCoverage{}, err
	}
	saved := gaps.coverage()
	c.gaps = append(saved.gaps, c.gaps...)
	c.legacy = append(saved.legacy, c.legacy...)
	return c, nil
}

// Missing 查询包括两端的秒数。小时告警传入旧采样结束点窗口，
// 对应的实际事件窗口比它早一秒，同 readTrafficFile 的分桶规则。
func (c HistoryCoverage) Missing(from, through int64, hourly bool) bool {
	if c.invalid {
		return true
	}
	for _, g := range c.legacy {
		if g[0] <= through && g[1] >= from {
			return true
		}
	}
	if hourly {
		from--
		through--
	}
	for _, g := range c.gaps {
		if g[0] <= through && g[1] >= from {
			return true
		}
	}
	return false
}
