// Package recordctl 定义 httpd 与 dpid 共用的录制文件协议。
// httpd 发布请求和停止标记。dpid 领取请求后，直到写完最终回执才释放领取标记。
// 两边只在变更或读取这一组小文件时短暂锁定目录，录制和导出均不持锁。
package recordctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

const (
	DefaultMinutes = 10
	MaxMinutes     = 30
)

var pcapName = regexp.MustCompile(`^rec-[0-9]{8}-[0-9]{6}(-[0-9]{1,10})?\.pcap$`)

// IsPcap 同时识别旧版录制名和带独立编号的新文件名。
func IsPcap(name string) bool { return pcapName.MatchString(name) }

type Control struct {
	*os.File
	Request, Claimed, Stop, Status string
}

func Lock(run string) (*Control, error) {
	dir := filepath.Join(run, "capture_rec")
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if os.IsNotExist(err) {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
		f, err = os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	}
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &Control{File: f, Request: filepath.Join(run, "capture_record.request"),
				Claimed: filepath.Join(run, "capture_record.claimed"), Stop: filepath.Join(run, "capture_record.stop"),
				Status: filepath.Join(dir, "status.json")}, nil
		}
		if (err != syscall.EWOULDBLOCK && err != syscall.EINTR) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Minutes 只为成功读取的旧格式内容保留原有默认值，读不到请求绝不能开录。
func Minutes(path string) (int, error) {
	b, err := runfs.ReadRegular(path, 64)
	if err != nil {
		return 0, err
	}
	m, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || m < 1 || m > MaxMinutes {
		return DefaultMinutes, nil
	}
	return m, nil
}

func Remove(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func Present(path string) bool {
	_, err := os.Lstat(path)
	return !os.IsNotExist(err)
}

func (c *Control) ReadStatus() (map[string]any, error) {
	b, err := runfs.ReadRegular(c.Status, 4096)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st map[string]any
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if _, ok := st["recording"].(bool); !ok {
		return nil, errors.New("录制状态不完整")
	}
	return st, nil
}

// View 读取同一瞬间的命令及回执。领取至开始间的空窗也属于进行中。
func (c *Control) View() (map[string]any, error) {
	st, err := c.ReadStatus()
	if err != nil {
		return nil, err
	}
	claimed := Present(c.Claimed)
	active := st["recording"] == true
	switch {
	case Present(c.Stop):
		if !claimed && !active {
			return map[string]any{"recording": false, "state": "cancelled", "cancelled": true}, nil
		}
		if !active {
			st = map[string]any{"recording": false}
		}
		st["state"], st["stopping"] = "stopping", true
	case active || st["stopping"] == true:
		return st, nil
	case claimed || Present(c.Request):
		path, state := c.Request, "queued"
		if claimed {
			path, state = c.Claimed, "starting"
			if st["state"] == "waiting" {
				state = "waiting"
			}
		}
		m, err := Minutes(path)
		if err != nil {
			return nil, fmt.Errorf("读取录制请求失败 %w", err)
		}
		st = map[string]any{"recording": false, "requested": true, "state": state, "minutes": m}
	}
	return st, nil
}
