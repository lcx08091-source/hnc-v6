package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"

	"hnc.io/dpid/output"
)

// 只限制本次读取的资源，不改变历史保留天数。常规诊断软阈值分别是
// 10/5 MiB，分钟记录由看门狗封顶 512 KiB，额外空间兼容旧版设备。
const (
	maxRawStatsBytes    = 32 << 20
	maxDailyStatsBytes  = 16 << 20
	maxOnlineStatsBytes = 1 << 20
)

var errStatsInput = errors.New("统计文件不可读或没有可核实的记录")

// 先锁定要读取的提交长度，再逐行解码。失去锁、读取短缺或行过长时，
// 禁止把前半段合计作为完整统计。未创建文件代表尚无记录。
func scanStatsRows(ctx context.Context, path string, maxBytes int64, lineLimit int, accept func([]byte) bool) (partial bool, err error) {
	f, size, err := output.OpenHistorySnapshot(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if size < 0 || size > maxBytes {
		return false, errStatsInput
	}
	limited := &io.LimitedReader{R: f, N: size}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, 8192), lineLimit)
	valid := false
	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if accept(line) {
			valid = true
		} else {
			partial = true
		}
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	if limited.N != 0 || partial && !valid {
		return false, errStatsInput
	}
	return partial, nil
}

func statsDataStatus(partial, sampled bool) string {
	switch {
	case partial:
		return "partial"
	case !sampled:
		return "empty"
	default:
		return "ok"
	}
}

func statsUnavailableBody() map[string]any {
	return map[string]any{
		"ok": false, "available": false, "data_status": "unavailable",
		"error": "统计记录暂时不可用，请检查数据文件或稍后重试。",
	}
}

func statsUnavailable(w http.ResponseWriter) {
	writeJSON(w, http.StatusServiceUnavailable, statsUnavailableBody())
}
