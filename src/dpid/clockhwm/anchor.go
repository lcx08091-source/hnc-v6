package clockhwm

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
)

// Anchor 与 ./bin/hnc_clock.sh 共享。只把经过验证的墙钟和当时的开机秒数配对。
// 高水位仍是原来的单行十进制秒，旧版无需理解这个额外的文件。
type Anchor struct {
	Wall, Up int64
	Boot     string
}

const AnchorName = "clock_anchor"

var BootID = sync.OnceValue(func() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if s := strings.TrimSpace(string(b)); err == nil && validBoot(s) {
		return s
	}
	return "-"
})

func validBoot(s string) bool {
	if s == "-" {
		return true
	}
	if len(s) != 36 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF-", r) {
			return false
		}
	}
	return true
}

// Uptime 包括挂起时间，墙钟校准不会改变这个数值。
func Uptime() (time.Duration, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil && v >= 0 && v <= float64(MaxUnix) {
				return time.Duration(v * float64(time.Second)), true
			}
		}
	}
	return 0, false
}

func (a Anchor) String() string {
	return fmt.Sprintf("%d %d %s", a.Wall, a.Up, a.Boot)
}

func LoadAnchor(dir string) (Anchor, error) {
	b, err := runfs.ReadRegular(filepath.Join(dir, AnchorName), MaxBytes)
	if os.IsNotExist(err) {
		return Anchor{}, nil
	}
	if err != nil {
		return Anchor{}, err
	}
	s := strings.TrimSuffix(string(b), "\n")
	f := strings.Split(s, " ")
	if len(f) != 3 || !validBoot(f[2]) {
		return Anchor{}, ErrInvalid
	}
	wall, e1 := strconv.ParseInt(f[0], 10, 64)
	up, e2 := strconv.ParseInt(f[1], 10, 64)
	a := Anchor{Wall: wall, Up: up, Boot: f[2]}
	if e1 != nil || e2 != nil || !Sane(wall, 0) || up < 0 || up > wall || a.String() != s {
		return Anchor{}, ErrInvalid
	}
	return a, nil
}

func (a Anchor) SameBoot(current Anchor) bool {
	return a.Wall > 0 && a.Boot == current.Boot && current.Up >= a.Up
}

// Project 用同一开机代次的时长推演墙钟。换代或升级前只有高水位时，
// 只能证明旧日期；跨日必须等待对时，不能把关机时长直接猜成墙钟差。
func (a Anchor) Project(current Anchor, hwm int64) int64 {
	if a.SameBoot(current) {
		return a.Wall + (current.Up - a.Up)
	}
	if known := max(hwm, a.Wall); known >= MinUnix {
		return known
	}
	return current.Wall
}

// 本地时区和计费时区可在不同的时刻过午夜。其他写者允许的同日小幅
// 前跳不一定适用于本账期。报告和记账只认高水位与实际开机经过时间共同确认的日期。
func (a Anchor) DateBounds(now time.Time, cur Anchor, hwm int64) (expected, known int64, rollback bool) {
	expected = a.Project(cur, hwm)
	known = min(expected, max(hwm, a.Wall))
	rollback = cur.Wall < known && now.Format(time.DateOnly) != time.Unix(known, 0).In(now.Location()).Format(time.DateOnly)
	return
}

// DateOK 仅允许经过时间已经抵达的日期。按当前时区同时投影两个时刻，
// 正常换区、夏令时与长时间挂起均不受影响。
func DateOK(now time.Time, expected int64) bool {
	if now.Unix() <= expected {
		return true
	}
	return now.Format(time.DateOnly) == time.Unix(expected, 0).In(now.Location()).Format(time.DateOnly)
}
