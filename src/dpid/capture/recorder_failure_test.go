package capture

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/recordctl"
)

type recordingFault struct {
	*os.File
	step   string
	writes int
}

func (f *recordingFault) Write(b []byte) (int, error) {
	f.writes++
	if f.writes == 2 && f.step == "record_header" || f.writes == 3 && f.step == "payload" {
		return 0, syscall.ENOSPC
	}
	if f.writes == 3 && f.step == "short" {
		return f.File.Write(b[:1])
	}
	return f.File.Write(b)
}

func (f *recordingFault) Sync() error {
	if f.step == "sync" {
		return syscall.ENOSPC
	}
	return f.File.Sync()
}

func (f *recordingFault) Close() error {
	err := f.File.Close()
	if f.step == "close" {
		return errors.Join(err, syscall.EIO)
	}
	return err
}

func persistedRecording(t *testing.T, run string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(run, "capture_rec", "status.json"))
	var st map[string]any
	if err != nil || json.Unmarshal(b, &st) != nil {
		t.Fatal("录制回执不可读", err)
	}
	return st
}

func TestRecorderWriteErrors(t *testing.T) {
	for _, step := range []string{"record_header", "payload", "short", "sync", "close"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &Recorder{hncDir: t.TempDir(), runDir: t.TempDir()}
				defer r.Stop()
				if err := os.MkdirAll(r.stagingDir(), 0700); err != nil {
					t.Fatal(err)
				}
				f, err := os.CreateTemp(r.stagingDir(), "rec-20261230-120000-*.pcap")
				if err != nil {
					t.Fatal(err)
				}
				c, err := recordctl.Lock(r.runDir)
				if err != nil {
					t.Fatal(err)
				}
				err = r.begin(c, 1, f.Name(), &recordingFault{File: f, step: step})
				c.Close()
				if err != nil {
					t.Fatal(err)
				}
				r.Offer(false, []byte{1, 2, 3, 4}, fakeDNSEvent())
				synctest.Wait()
				if step == "sync" || step == "close" {
					r.Stop()
				}
				if r.Status()["recording"] != false {
					t.Fatalf("写错后仍在录制 %v", r.Status())
				}
				r.Offer(false, []byte{1, 2, 3, 4}, fakeDNSEvent())
				r.Stop()
				st := persistedRecording(t, r.runDir)
				if st["state"] != "failed" || st["error"] == nil || st["recording"] != false {
					t.Fatalf("写错未上报 %v", st)
				}
				files, err := os.ReadDir(filepath.Join(r.hncDir, "exports"))
				if err != nil || len(files) != 1 || filepath.Ext(files[0].Name()) != ".interrupted" || isRecPcapName(files[0].Name()) {
					t.Fatal("损坏录制未隔离", files, err)
				}
				fi, err := files[0].Info()
				if err != nil || step == "payload" && fi.Size() != 40 {
					t.Fatal("未触发正文写错", fi, err)
				}
				t.Logf("回执 %v，隔离 %d 字节，无正式录制", st["state"], fi.Size())
				startSessionForTest(t, r, 1)
				r.Offer(false, []byte{1, 2, 3, 4}, fakeDNSEvent())
				r.Stop()
				if lens := readRecPackets(t, r); len(lens) != 1 || lens[0] != 4 {
					t.Fatalf("恢复后仍无法录制 %v", lens)
				}
			})
		})
	}
}

func TestRecorderPublishNeverReplaces(t *testing.T) {
	r := &Recorder{hncDir: t.TempDir(), runDir: t.TempDir()}
	s := startSessionForTest(t, r, 1)
	prior := filepath.Join(r.hncDir, "exports", filepath.Base(s.path))
	if err := os.WriteFile(prior, []byte("prior"), 0600); err != nil {
		t.Fatal(err)
	}
	r.Stop()
	st := persistedRecording(t, r.runDir)
	if st["state"] != "saved" || st["name"] == filepath.Base(prior) {
		t.Fatal(st)
	}
	file := filepath.Join(r.hncDir, "exports", st["name"].(string))
	if err := copyFileAtomic(file, prior); !os.IsExist(err) {
		t.Fatalf("跨盘发布未拒绝同名文件 %v", err)
	}
	if b, err := os.ReadFile(prior); err != nil || string(b) != "prior" {
		t.Fatal("已导出文件被覆盖", err)
	}
	if b, err := os.ReadFile(file); err != nil || len(b) != 24 {
		t.Fatal("新录制未独立发布", err)
	}
}

func TestRecorderExitRecovery(t *testing.T) {
	// 用短生命周期的独立进程生成真实未收尾文件，不打开任何采集句柄。
	if n := len(os.Args); n > 2 && os.Args[n-2] == "--recording-child" {
		root := os.Args[n-1]
		r := &Recorder{hncDir: root, runDir: filepath.Join(root, "run"), source: testRecordingSource}
		if err := os.WriteFile(filepath.Join(r.runDir, "capture_record.request"), []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
		r.pollTick()
		if r.Status()["recording"] != true {
			t.Fatal("子进程未启动录制")
		}
		return
	}
	root := t.TempDir()
	run := filepath.Join(root, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRecorderExitRecovery$", "-test.timeout=8s", "--", "--recording-child", root)
	if b, err := child.CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	if persistedRecording(t, run)["recording"] != true {
		t.Fatal("退出前未留下活动回执")
	}
	for _, name := range []string{"capture_record.request", "capture_record.stop"} {
		if err := os.WriteFile(filepath.Join(run, name), []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2 {
		r := NewRecorder(root, run, func() (string, string) { return "ok", "" })
		r.Stop()
		r.Close()
		st := persistedRecording(t, run)
		if st["recording"] != false || st["state"] != "interrupted" {
			t.Fatal(st)
		}
		for _, name := range []string{"capture_record.request", "capture_record.claimed", "capture_record.stop"} {
			if _, err := os.Lstat(filepath.Join(run, name)); !os.IsNotExist(err) {
				t.Fatal("遗留命令", name, err)
			}
		}
		files, err := os.ReadDir(filepath.Join(root, "exports"))
		if err != nil || len(files) != 1 || filepath.Ext(files[0].Name()) != ".interrupted" {
			t.Fatal("暂存文件未正确隔离", files, err)
		}
		t.Logf("重启 %d，状态 %v，无遗留命令或活动文件", i+1, st["state"])
	}
}

func TestRecorderStopWaitsForSave(t *testing.T) {
	for _, manual := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			root, run := t.TempDir(), t.TempDir()
			r := NewRecorder(root, run, func() (string, string) { return "ok", "" })
			defer r.Close()
			if err := os.WriteFile(filepath.Join(run, "capture_record.request"), []byte("1"), 0600); err != nil {
				t.Fatal(err)
			}
			synctest.Sleep(10 * time.Second)
			synctest.Wait()
			r.Offer(false, []byte{1, 2, 3, 4}, fakeDNSEvent())
			if manual {
				r.Stop()
			}
			r.Close()
			if st := persistedRecording(t, run); st["state"] != "saved" || st["recording"] != false {
				t.Fatal(st)
			}
			if packets := readRecPackets(t, r); len(packets) != 1 || packets[0] != 4 {
				t.Fatal(packets)
			}
			t.Logf("先停止=%t，退出前已确认一次正式导出，含完整合成记录", manual)
		})
	}
}

func TestRecorderMissingSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root, run := t.TempDir(), t.TempDir()
		r := NewRecorder(root, run, nil)
		defer r.Close()
		if err := os.WriteFile(filepath.Join(run, "capture_record.request"), []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(10 * time.Second)
		synctest.Wait()
		if st := r.Status(); st["recording"] != false || st["state"] != "waiting" {
			t.Fatalf("未接入来源不能确认在录 %v", st)
		}
		if err := os.Remove(filepath.Join(run, "capture_record.claimed")); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(2 * time.Second)
		synctest.Wait()
		if st := persistedRecording(t, run); st["reason_code"] != "request_unreadable" || st["recording"] != false {
			t.Fatalf("等待期间请求消失不能永久显示等待 %v", st)
		}
	})
}

func TestRecorderStatusRetryDoesNotRestart(t *testing.T) {
	r := &Recorder{hncDir: t.TempDir(), runDir: t.TempDir()}
	startSessionForTest(t, r, 1)
	status := filepath.Join(r.recDir(), "status.json")
	if err := os.Remove(status); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(status, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(status, "fixture"), []byte("busy"), 0600); err != nil {
		t.Fatal(err)
	}
	r.Stop()
	if r.Status()["recording"] != false {
		t.Fatal("状态文件不可写时必须停止入口")
	}
	if err := os.RemoveAll(status); err != nil {
		t.Fatal(err)
	}
	r.pollTick()
	r.pollTick()
	if st := persistedRecording(t, r.runDir); st["state"] != "saved" || st["recording"] != false {
		t.Fatalf("保存回执未补发 %v", st)
	}
	if lens := readRecPackets(t, r); len(lens) != 0 {
		t.Fatal(lens)
	}
}
