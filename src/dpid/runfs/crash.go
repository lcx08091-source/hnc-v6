package runfs

import (
	"bytes"
	"strconv"
	"time"
)

// 与 hnc_launcher.c 共享的历史格式：每行一个 Unix 秒，包含启动时的保护预记。
const (
	CrashWindow      = time.Minute
	CrashMaxBytes    = 4096
	crashSkewSeconds = 5
)

// RecentCrashMarks 返回可确认的保护记录和整份数据是否可信。异常行不能抹掉
// 其他真实记录，但也不能把损坏文件报告为零，或用部分内容覆盖原件。
func RecentCrashMarks(data []byte, now time.Time) (recent []int64, valid bool) {
	valid = true
	unix := now.Unix()
	for row := range bytes.Lines(data) {
		row = bytes.Trim(row, " \t\r\n")
		if len(row) == 0 {
			continue
		}
		ts, err := strconv.ParseInt(string(row), 10, 64)
		if err != nil || ts <= 0 || ts > unix+crashSkewSeconds {
			valid = false
			continue
		}
		if ts >= unix-int64(CrashWindow/time.Second) {
			recent = append(recent, ts)
		}
	}
	return
}
