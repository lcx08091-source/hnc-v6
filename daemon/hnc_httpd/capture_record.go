// capture_record.go 只发布命令。录制资格、起止和最终保存结果由持锁的 dpid 确认。
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"hnc.io/dpid/recordctl"
	"hnc.io/dpid/runfs"
)

func captureRecordStatus(hncDir string) map[string]any {
	c, err := recordctl.Lock(filepath.Join(hncDir, "run"))
	if err != nil {
		return nil
	}
	defer c.Close()
	st, err := c.View()
	if err != nil {
		return nil
	}
	return st
}

func captureReply(st map[string]any, err error) actionResp {
	if err != nil {
		return actionResp{Error: "录制命令未确认", Detail: err.Error()}
	}
	b, _ := json.Marshal(st)
	return actionResp{OK: true, Detail: string(b)}
}

func actionCaptureRecord(s *server, p map[string]string) actionResp {
	if s == nil || strings.TrimSpace(s.hncDir) == "" {
		return actionResp{Error: "server uninitialized", Detail: "missing hncDir"}
	}
	minutes := recordctl.DefaultMinutes
	if v := p["minutes"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > recordctl.MaxMinutes {
			return actionResp{Error: "bad params", Detail: "minutes 需为 1~30"}
		}
		minutes = n
	}
	c, err := recordctl.Lock(filepath.Join(s.hncDir, "run"))
	if err != nil {
		return captureReply(nil, err)
	}
	defer c.Close()
	st, err := c.View()
	if err != nil {
		return captureReply(nil, err)
	}
	// 重复提交返回原会话的时长和进度，不能改写请求或撤销已有停止命令。
	if st["recording"] != true && st["requested"] != true && st["stopping"] != true {
		// 新请求写成后才移除撤销标记，避免提交失败时重新显示上次的保存结果。
		if err := runfs.WriteAtomic(c.Request, []byte(strconv.Itoa(minutes)+"\n"), 0600, false); err != nil {
			return captureReply(nil, err)
		}
		if err := recordctl.Remove(c.Stop); err != nil {
			return captureReply(nil, errors.Join(err, recordctl.Remove(c.Request)))
		}
		s.markBlackboxCaptureMinutes(minutes)
		st = map[string]any{"recording": false, "state": "queued", "minutes": minutes}
	}
	st["requested"] = true
	st["privacy"] = "录制可能包含热点设备和已开启本机采集的手机访问的域名，只存本机，请勿随意分享"
	return captureReply(st, nil)
}

func actionCaptureRecordStop(s *server) actionResp {
	if s == nil || strings.TrimSpace(s.hncDir) == "" {
		return actionResp{Error: "server uninitialized", Detail: "missing hncDir"}
	}
	c, err := recordctl.Lock(filepath.Join(s.hncDir, "run"))
	if err != nil {
		return captureReply(nil, err)
	}
	defer c.Close()
	st, err := c.ReadStatus()
	// 回执暂时不可读时也要请求停止，不能擅自宣称已取消。先通知活动会话，再撤回队列。
	if err != nil || st["recording"] == true || recordctl.Present(c.Claimed) {
		if err := runfs.WriteAtomic(c.Stop, []byte("1\n"), 0600, false); err != nil {
			return captureReply(nil, err)
		}
		if err := recordctl.Remove(c.Request); err != nil {
			return captureReply(nil, err)
		}
		if st["recording"] != true {
			st = map[string]any{"recording": false}
		}
		st["stopping"], st["state"] = true, "stopping"
	} else {
		// 与 dpid 的原子领取互斥。重复撤销与健康查询都不能读到上一次保存回执。
		if recordctl.Present(c.Request) {
			if err := os.Rename(c.Request, c.Stop); err != nil {
				return captureReply(nil, err)
			}
		}
		if recordctl.Present(c.Stop) {
			st = map[string]any{"recording": false, "state": "cancelled", "cancelled": true}
		} else if st == nil {
			st = map[string]any{"recording": false, "state": "idle"}
		}
	}
	s.clearBlackboxCapture()
	return captureReply(st, nil)
}

func actionCaptureRecordDispatch(s *server, action string, p map[string]string) (actionResp, bool) {
	switch action {
	case "capture_record":
		return actionCaptureRecord(s, p), true
	case "capture_record_stop":
		return actionCaptureRecordStop(s), true
	}
	return actionResp{}, false
}

func isCaptureRecPcap(n string) bool { return recordctl.IsPcap(n) }
