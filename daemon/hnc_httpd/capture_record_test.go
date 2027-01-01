package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func recordingServer(t *testing.T) *server {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "run", "capture_rec"), 0700); err != nil {
		t.Fatal(err)
	}
	return &server{hncDir: root}
}

func recordingAction(t *testing.T, s *server, minutes string) map[string]any {
	t.Helper()
	action := "capture_record"
	if minutes == "" {
		action = "capture_record_stop"
	}
	resp, ok := dispatchSelfcheckAction(s, action, map[string]string{"minutes": minutes})
	var status map[string]any
	if !ok || !resp.OK || json.Unmarshal([]byte(resp.Detail), &status) != nil {
		t.Fatalf("%s 回执异常 %+v", action, resp)
	}
	return status
}

func TestCaptureRecordCommandOrder(t *testing.T) {
	for _, step := range []string{"queued", "claimed", "recording", "recording_with_queue"} {
		t.Run(step, func(t *testing.T) {
			s := recordingServer(t)
			run := filepath.Join(s.hncDir, "run")
			request := filepath.Join(run, "capture_record.request")
			claim := filepath.Join(run, "capture_record.claimed")
			recordingAction(t, s, "1")
			if step != "queued" {
				if err := os.Rename(request, claim); err != nil {
					t.Fatal(err)
				}
			}
			if step == "recording" || step == "recording_with_queue" {
				if err := os.WriteFile(filepath.Join(run, "capture_rec/status.json"), []byte(`{"recording":true,"minutes":1}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			again := recordingAction(t, s, "2")
			if again["minutes"] != float64(1) {
				t.Errorf("重复开始改写了时长 %v", again)
			}
			if step == "recording_with_queue" {
				if err := os.WriteFile(request, []byte("2\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ack := recordingAction(t, s, "")
			if _, err := os.Stat(request); !os.IsNotExist(err) {
				t.Fatalf("队列未撤销 %v", err)
			}
			if step == "queued" {
				if ack["cancelled"] != true || ack["recording"] != false {
					t.Fatalf("未领取时可确认撤销 %v", ack)
				}
				return
			}
			for _, st := range []map[string]any{ack, captureRecordStatus(s.hncDir), recordingAction(t, s, "")} {
				if st["stopping"] != true || st["cancelled"] == true {
					t.Errorf("尚未收尾就误报取消 %v", st)
				}
			}
			if _, err := os.Stat(filepath.Join(run, "capture_record.stop")); err != nil {
				t.Fatalf("已领取的会话未收到停止命令 %v", err)
			}
		})
	}
}

func TestCaptureRecordCancelMustNotReturnPriorSave(t *testing.T) {
	s := recordingServer(t)
	if err := os.WriteFile(filepath.Join(s.hncDir, "run", "capture_rec", "status.json"), []byte(`{"recording":false,"state":"saved","name":"rec-20261230-120000.pcap"}`), 0600); err != nil {
		t.Fatal(err)
	}
	recordingAction(t, s, "1")
	for range 2 {
		if ack := recordingAction(t, s, ""); ack["state"] != "cancelled" || ack["cancelled"] != true {
			t.Fatalf("撤销重复请求回读了上一次结果 %v", ack)
		}
	}
	if st := captureRecordStatus(s.hncDir); st["state"] != "cancelled" {
		t.Fatal(st)
	}
	if st := recordingAction(t, s, "2"); st["state"] != "queued" || st["minutes"] != float64(2) {
		t.Fatal(st)
	}
}

func TestCaptureRecordFailedStartPreservesCancellation(t *testing.T) {
	s := recordingServer(t)
	run := filepath.Join(s.hncDir, "run")
	prior := []byte(`{"recording":false,"state":"saved","name":"rec-20261230-120000.pcap"}`)
	if err := os.WriteFile(filepath.Join(run, "capture_rec", "status.json"), prior, 0600); err != nil {
		t.Fatal(err)
	}
	recordingAction(t, s, "1")
	if st := recordingAction(t, s, ""); st["state"] != "cancelled" {
		t.Fatal(st)
	}
	// 让新请求在原子替换时失败，随后恢复目录。
	request := filepath.Join(run, "capture_record.request")
	if err := os.Mkdir(request, 0700); err != nil {
		t.Fatal(err)
	}
	if reply := actionCaptureRecord(s, map[string]string{"minutes": "2"}); reply.OK {
		t.Fatal("写请求失败却确认提交", reply)
	}
	if err := os.Remove(request); err != nil {
		t.Fatal(err)
	}
	if st := captureRecordStatus(s.hncDir); st["state"] != "cancelled" {
		t.Fatalf("提交失败丢失撤销状态 %v", st)
	}
	if st := recordingAction(t, s, "2"); st["state"] != "queued" {
		t.Fatal(st)
	}
}

func TestCaptureRecordUnremovableStop(t *testing.T) {
	s := recordingServer(t)
	run := filepath.Join(s.hncDir, "run")
	stop := filepath.Join(run, "capture_record.stop")
	if err := os.Mkdir(stop, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stop, "busy"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if reply := actionCaptureRecord(s, map[string]string{"minutes": "2"}); reply.OK {
		t.Fatal("未能移除停止标记却确认提交", reply)
	}
	if _, err := os.Stat(filepath.Join(run, "capture_record.request")); !os.IsNotExist(err) {
		t.Fatal("失败后不应遗留录制请求", err)
	}
}
