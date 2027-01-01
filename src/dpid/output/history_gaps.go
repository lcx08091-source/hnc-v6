package output

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"sort"

	"hnc.io/dpid/runfs"
)

// 只有重试容量不足、进程中断等无法补齐的时段才需要此文件。
// 与可清理的 stats.write_err 分开，否则下一次成功补写就会抹去更早的缺口。
const maxHistoryGaps = 128

func historyGaps(path string) ([][2]int64, os.FileInfo, error) {
	st, err := HistoryFileInfo(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if st.Size() > 8192 {
		return nil, nil, os.ErrInvalid
	}
	raw, err := runfs.ReadRegularTail(path, st, 8192)
	if err != nil {
		return nil, nil, err
	}
	var gaps [][2]int64
	if json.Unmarshal(raw, &gaps) != nil || len(gaps) == 0 || len(gaps) > maxHistoryGaps {
		return nil, nil, os.ErrInvalid
	}
	for i, g := range gaps {
		if g[0] <= 0 || g[0] > g[1] || i > 0 && g[0] <= gaps[i-1][1] {
			return nil, nil, os.ErrInvalid
		}
	}
	return gaps, st, nil
}

// HistoryGapBetween 仅标记与缺口重叠的查询。起止时间均含边界秒。
func HistoryGapBetween(dir string, from, through int64) (bool, error) {
	gaps, _, err := historyGaps(filepath.Join(dir, "stats.gaps"))
	return HistoryCoverage{gaps: gaps}.Missing(from, through, false), err
}

func (h *HistorySampler) saveGap(from, through int64) error {
	if err := ensureHistoryDir(h.dir, true); err != nil {
		return err
	}
	path := filepath.Join(h.dir, "stats.gaps")
	gaps, st, err := historyGaps(path)
	if err != nil {
		return err
	}
	gaps = append(gaps, [2]int64{max(1, min(from, through)), max(1, from, through)})
	sort.Slice(gaps, func(i, j int) bool { return gaps[i][0] < gaps[j][0] })
	out := gaps[:0]
	for _, g := range gaps {
		if n := len(out); n > 0 && out[n-1][1] >= g[0] {
			out[n-1][1] = max(out[n-1][1], g[1])
		} else {
			out = append(out, g)
		}
	}
	// 极端反复中断时合并最早两段，宁可保守提示也不丢掉旧缺口。
	if len(out) > maxHistoryGaps {
		out[1][0] = out[0][0]
		out = out[1:]
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = runfs.PublishJournal(path, raw, 0600, st)
	return err
}
