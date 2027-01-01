// Package clockhwm —— 时钟可信规则与高水位读取的唯一权威(v5.26 T6)。
//
// 「时钟是否可信(≥2025 且 不早于高水位 − 600 秒)」此前有三份:
// daemon/hnc_httpd/clock_guard.go 的 clockSaneAt(本地年份判断)、
// bin/hnc_clock.sh 的 hnc_clock_sane(shell, 给脚本用)、hnc_watchdog
// duties.go 的 clockSaneNow。三份的「2025 边界」口径原本就有细微
// 差异(本地年份 vs UTC 时间戳), 本包以 MinUnix(UTC)为准统一。
// shell 版保留(给 shell 脚本用), 由镜像测试锁定一致。
//
// 唯一允许重置高水位的地方仍是 clock_guard.go，本包只读。
package clockhwm

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/runfs"
)

const (
	// MinUnix 2025-01-01T00:00:00Z —— 低于此视为开机未对时(1970/2000)。
	MinUnix int64 = 1735689600
	// MaxUnix 2038-01-01T00:00:00Z (2037-12-31 上界) —— 高于此视为未来跳变。
	MaxUnix int64 = 2145916800
	// BackTolerance 允许落后高水位的秒数(小幅 NTP 回拨)。
	BackTolerance int64 = 600
)

// MaxBytes 与 ./bin/hnc_clock.sh 一致。高水位是单行十进制秒。
const MaxBytes = 64

// ErrInvalid 只表示已读到小文件但内容不合法。不能把权限错误、链接或
// 非普通文件当作可修复的时间戳，更不能覆盖它们。
var ErrInvalid = errors.New("时钟高水位格式或范围无效")

type Snapshot struct {
	Unix int64
	info os.FileInfo
}

// Current 只对 Load 成功或返回 ErrInvalid 的快照有效。提交重置前、
// 读缓存时均检查现有文件，防止忽略其他进程已推进的水位。
func (s Snapshot) Current(path string) bool {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return os.IsNotExist(err) && s.info == nil
	}
	if !dir.IsDir() {
		return false
	}
	if s.info == nil {
		_, err := os.Lstat(path)
		return os.IsNotExist(err)
	}
	return runfs.StillSource(path, s.info)
}

// Load 与旧的 ReadHWM 区分开。缺失或单个 0 表示首次使用，损坏不可等同于首次使用。
func Load(path string) (Snapshot, error) {
	var st Snapshot
	dir, err := os.Lstat(filepath.Dir(path))
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if !dir.IsDir() {
		return st, errors.New("时钟高水位目录无效")
	}
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if fi.Size() > MaxBytes {
		return st, errors.New("时钟高水位文件过长")
	}
	b, err := runfs.ReadRegularTail(path, fi, MaxBytes)
	if err != nil {
		return st, err
	}
	st.info = fi
	s := strings.Trim(strings.TrimSuffix(string(b), "\n"), " \t\r\f\v")
	if s == "" {
		return st, ErrInvalid
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return st, ErrInvalid
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v > MaxUnix {
		return st, ErrInvalid
	}
	st.Unix = v
	return st, nil
}

// FileSane 给只读消费者使用。坏文件先等待权威写入器修复。
func FileSane(path string, now int64) bool {
	s, err := Load(path)
	return err == nil && Sane(now, s.Unix) && s.dateOK(path, now)
}

func (s Snapshot) dateOK(path string, now int64) bool {
	a, err := LoadAnchor(filepath.Dir(path))
	if err != nil {
		return false
	}
	up, _ := Uptime()
	current := Anchor{Wall: now, Up: int64(up / time.Second), Boot: BootID()}
	wall := time.Unix(now, 0)
	expected, _, rollback := a.DateBounds(wall, current, s.Unix)
	return !rollback && DateOK(wall, expected)
}

// ReadHWM 保留旧接口的首行兼容语义。需要判定能否记账时使用 FileSane。
func ReadHWM(path string) int64 {
	b, err := runfs.ReadRegular(path, MaxBytes)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0]), 10, 64)
	if err != nil || v <= 0 || v > MaxUnix {
		return 0
	}
	return v
}

// Sane 纯函数: MinUnix ≤ now ≤ MaxUnix 且(无有效高水位 或 now ≥ hwm − BackTolerance)。
func Sane(nowUnix, hwm int64) bool {
	if nowUnix < MinUnix || nowUnix > MaxUnix || hwm > MaxUnix {
		return false
	}
	if hwm > 0 && nowUnix < hwm-BackTolerance {
		return false
	}
	return true
}
