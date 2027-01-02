package output

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"sort"

	"hnc.io/dpid/runfs"
)

const maxHistoryGaps = 128

// Events 是事件时间。旧版的 Ends 是采样结束点，只有按小时比较时两者才差一秒。
// Blocked 只覆盖当前写者还保存在采集端、没有进入待补文件的增量。
type historyGapLog struct {
	Events  [][2]int64 `json:"events,omitempty"`
	Ends    [][2]int64 `json:"ends,omitempty"`
	Blocked *[2]int64  `json:"blocked,omitempty"`
}

func historyGaps(path string) (historyGapLog, os.FileInfo, error) {
	var g historyGapLog
	st, err := HistoryFileInfo(path)
	if os.IsNotExist(err) {
		return g, nil, nil
	}
	if err != nil {
		return g, nil, err
	}
	if st.Size() > 8192 {
		return g, nil, os.ErrInvalid
	}
	raw, err := runfs.ReadRegularTail(path, st, 8192)
	if err != nil {
		return g, nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		err = json.Unmarshal(raw, &g.Events)
	} else {
		err = json.Unmarshal(raw, &g, json.RejectUnknownMembers(true))
	}
	n := len(g.Events) + len(g.Ends)
	if err != nil || n > maxHistoryGaps || n == 0 && g.Blocked == nil {
		return historyGapLog{}, nil, os.ErrInvalid
	}
	if b := g.Blocked; b != nil && (b[0] <= 0 || b[0] > b[1]) {
		return historyGapLog{}, nil, os.ErrInvalid
	}
	for _, gaps := range [][][2]int64{g.Events, g.Ends} {
		for i, span := range gaps {
			if span[0] <= 0 || span[0] > span[1] || i > 0 && span[0] <= gaps[i-1][1] {
				return historyGapLog{}, nil, os.ErrInvalid
			}
		}
	}
	return g, st, nil
}

// HistoryGapBetween 仅标记与缺口重叠的查询。起止时间均含边界秒。
func HistoryGapBetween(dir string, from, through int64) (bool, error) {
	gaps, _, err := historyGaps(filepath.Join(dir, "stats.gaps"))
	return gaps.coverage().Missing(from, through, false), err
}

func (g *historyGapLog) add(m historyMarker) {
	target := &g.Events
	if m.legacy {
		target = &g.Ends
	}
	gaps := append(*target, [2]int64{max(1, min(m.from, m.through)), max(1, m.from, m.through)})
	sort.Slice(gaps, func(i, j int) bool { return gaps[i][0] < gaps[j][0] })
	out := gaps[:0]
	for _, span := range gaps {
		if n := len(out); n > 0 && out[n-1][1] >= span[0] {
			out[n-1][1] = max(out[n-1][1], span[1])
		} else {
			out = append(out, span)
		}
	}
	*target = out
	// 极端反复中断时只合并同一口径的两段，保留旧缺口。
	if len(g.Events)+len(g.Ends) > maxHistoryGaps {
		target = &g.Events
		if len(g.Ends) > len(g.Events) {
			target = &g.Ends
		}
		spans := *target
		spans[1][0] = spans[0][0]
		*target = spans[1:]
	}
}

func (g historyGapLog) save(path string, st os.FileInfo) (os.FileInfo, error) {
	if len(g.Ends) == 0 && g.Blocked == nil && len(g.Events) == 0 {
		if !runfs.StillSource(path, st) {
			return nil, os.ErrInvalid
		}
		return nil, os.Remove(path)
	}
	if err := ensureHistoryDir(filepath.Dir(path), true); err != nil {
		return nil, err
	}
	var data any = g
	if len(g.Ends) == 0 && g.Blocked == nil {
		data = g.Events
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return runfs.PublishJournal(path, raw, 0600, st)
}

func (h *HistorySampler) saveGap(from, through int64) error {
	return h.saveInterrupted(historyMarker{from: from, through: through})
}

func (h *HistorySampler) saveInterrupted(m historyMarker) error {
	path := filepath.Join(h.dir, "stats.gaps")
	g, st, err := historyGaps(path)
	if err != nil {
		return err
	}
	g.add(m)
	_, err = g.save(path, st)
	return err
}

// 新进程没有上一轮的内存增量，先把旧提示转成永久缺口。只有原写者提交后才可清除。
func (h *HistorySampler) setBlocked(span *[2]int64) error {
	path := filepath.Join(h.dir, "stats.gaps")
	g, st, err := historyGaps(path)
	if err != nil {
		return err
	}
	if prev := g.Blocked; prev != nil {
		if h.blocked == nil || *h.blocked != *prev {
			g.add(historyMarker{from: prev[0], through: prev[1]})
		} else if span != nil {
			span[0] = min(span[0], prev[0])
			span[1] = max(span[1], prev[1])
			if *span == *prev {
				return nil
			}
		}
	} else if span == nil {
		h.blocked = nil
		return nil
	}
	g.Blocked = span
	published, err := g.save(path, st)
	if err == nil || published != nil {
		h.blocked = span
	}
	return err
}
