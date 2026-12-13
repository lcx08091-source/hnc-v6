// Package ruleseen 保存有持久规则的设备最后一次被看门狗观测到的时间。
// 每条记录只包含 MAC 和秒数。离线回收另用 Since 和写入间隔作为保护，
// 它们都不代表设备真的在那个时刻出现。
package ruleseen

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"hnc.io/dpid/clockhwm"
	"hnc.io/dpid/runfs"
)

const (
	Name     = "rule_seen.v1"
	Pending  = "rule_seen.pending"
	MaxRows  = 16384
	Interval = int64(3600)
	maxBytes = 512 << 10
)

var ErrInvalid = errors.New("规则活动记录无效")

type Snapshot struct {
	Since   int64
	Written int64
	Last    map[string]int64
}

func ValidMAC(mac string) bool {
	if len(mac) != 17 {
		return false
	}
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func seconds(s string) int64 {
	if len(s) != 10 {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || !clockhwm.Sane(v, 0) {
		return 0
	}
	return v
}

// Load 只按已提交的完整代次读取。读者另行核对当前时钟，防止把未来样本展示为刚刚在线。
func Load(dir string) (Snapshot, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return Snapshot{}, err
	}
	if !info.IsDir() {
		return Snapshot{}, ErrInvalid
	}
	b, err := runfs.ReadRegular(filepath.Join(dir, Name), maxBytes)
	if err != nil {
		return Snapshot{}, err
	}
	return decode(b)
}

func decode(b []byte) (Snapshot, error) {
	if len(b) == 0 || len(b) > maxBytes || b[len(b)-1] != '\n' {
		return Snapshot{}, ErrInvalid
	}
	header, rows, ok := bytes.Cut(b, []byte{'\n'})
	if !ok || len(header) > 30 {
		return Snapshot{}, ErrInvalid
	}
	f := strings.Split(string(header), "\t")
	if len(f) != 4 || f[0] != "v1" {
		return Snapshot{}, ErrInvalid
	}
	since, written := seconds(f[1]), seconds(f[2])
	n, err := strconv.Atoi(f[3])
	if since == 0 || written < since || err != nil || n < 0 || n > MaxRows || strconv.Itoa(n) != f[3] || len(rows) != n*29 {
		return Snapshot{}, ErrInvalid
	}
	m := make(map[string]int64, n)
	for len(rows) > 0 {
		mac, ts := string(rows[:17]), seconds(string(rows[18:28]))
		if rows[17] != '\t' || rows[28] != '\n' || !ValidMAC(mac) || ts == 0 || ts > written || m[mac] != 0 {
			return Snapshot{}, ErrInvalid
		}
		m[mac] = ts
		rows = rows[29:]
	}
	return Snapshot{Since: since, Written: written, Last: m}, nil
}

func (s Snapshot) Encode() ([]byte, error) {
	if !clockhwm.Sane(s.Since, 0) || s.Since > s.Written || s.Written > clockhwm.MaxUnix || len(s.Last) > MaxRows {
		return nil, ErrInvalid
	}
	keys := make([]string, 0, len(s.Last))
	for mac, ts := range s.Last {
		if !ValidMAC(mac) || ts < clockhwm.MinUnix || ts > s.Written {
			return nil, ErrInvalid
		}
		keys = append(keys, mac)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.Grow(31 + len(keys)*29)
	fmt.Fprintf(&b, "v1\t%d\t%d\t%d\n", s.Since, s.Written, len(keys))
	for _, mac := range keys {
		fmt.Fprintf(&b, "%s\t%d\n", mac, s.Last[mac])
	}
	return b.Bytes(), nil
}
