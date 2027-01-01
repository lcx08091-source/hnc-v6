package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/capture"
)

func runRecording(t *testing.T, s *server, source func() (string, string)) *capture.Recorder {
	t.Helper()
	r := capture.NewRecorder(s.hncDir, filepath.Join(s.hncDir, "run"), source)
	synctest.Wait()
	return r
}

func advanceRecording(d time.Duration) {
	synctest.Sleep(d)
	synctest.Wait()
}

// 走实际列表和下载处理器核对每个文件，不能只检查目录或回执中的条数。
func recordingDownloads(t *testing.T, s *server) []int {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiExportList(w, httptest.NewRequest("GET", "/api/exports", nil))
	var data struct {
		Exports []struct {
			Name        string
			DownloadURL string `json:"download_url"`
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	var sizes []int
	for _, file := range data.Exports {
		if !isCaptureRecPcap(file.Name) || file.DownloadURL != "/api/exports/"+file.Name {
			t.Fatal(file)
		}
		out := httptest.NewRecorder()
		s.apiExportFile(out, httptest.NewRequest("GET", file.DownloadURL, nil))
		b := out.Body.Bytes()
		if out.Code != 200 || len(b) < 24 || binary.LittleEndian.Uint32(b) != 0xa1b2c3d4 {
			t.Fatalf("下载内容无效 %d, %d 字节", out.Code, len(b))
		}
		for p := 24; p < len(b); {
			if len(b)-p < 16 || uint64(binary.LittleEndian.Uint32(b[p+8:])) > uint64(len(b)-p-16) {
				t.Fatal("正式导出含截断记录")
			}
			p += 16 + int(binary.LittleEndian.Uint32(b[p+8:]))
		}
		sizes = append(sizes, len(b))
	}
	sort.Ints(sizes)
	return sizes
}

func TestCaptureRecordStopAndExpiry(t *testing.T) {
	for _, where := range []string{"before", "after", "legacy_queue", "expiry"} {
		t.Run(where, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := recordingServer(t)
				r := runRecording(t, s, func() (string, string) { return "ok", "" })
				defer r.Close()
				recordingAction(t, s, "1")
				if where == "before" {
					recordingAction(t, s, "2")
				}
				advanceRecording(10 * time.Second)
				if r.Status()["minutes"] != 1 || captureRecordStatus(s.hncDir)["recording"] != true {
					t.Fatal(r.Status())
				}
				if where != "before" {
					recordingAction(t, s, "2")
				}
				if where == "legacy_queue" {
					if err := os.WriteFile(filepath.Join(s.hncDir, "run", "capture_record.request"), []byte("2\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if where == "expiry" {
					advanceRecording(time.Minute)
				} else {
					if ack := recordingAction(t, s, ""); ack["stopping"] != true || ack["cancelled"] == true {
						t.Fatal(ack)
					}
					// 停止尚未完成时提交重复开始，不能清除停止命令。
					if ack := recordingAction(t, s, "3"); ack["stopping"] != true {
						t.Fatal(ack)
					}
					advanceRecording(2 * time.Second)
				}
				r.Offer(false, []byte{1, 2, 3, 4}, capture.Event{Kind: capture.EventDNS})
				advanceRecording(15 * time.Second)
				st := captureRecordStatus(s.hncDir)
				if r.Status()["recording"] != false || st["state"] != "saved" || st["name"] == nil {
					t.Fatal(st, r.Status())
				}
				sizes := recordingDownloads(t, s)
				if len(sizes) != 1 || sizes[0] != 24 {
					t.Fatalf("停止后仍录入事件或重复导出 %v", sizes)
				}
				t.Logf("终态 %v，正式下载 %v 字节", st["state"], sizes)
			})
		})
	}
}

func TestCaptureRecordCancelAcrossClaim(t *testing.T) {
	for _, where := range []string{"queued", "claiming", "missing_claim"} {
		t.Run(where, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := recordingServer(t)
				entered, release := make(chan struct{}), make(chan struct{})
				r := runRecording(t, s, func() (string, string) {
					close(entered)
					<-release
					return "ok", ""
				})
				defer r.Close()
				recordingAction(t, s, "1")
				var ack map[string]any
				if where == "queued" {
					ack = recordingAction(t, s, "")
					if ack["cancelled"] != true {
						t.Fatal(ack)
					}
				} else {
					advanceRecording(10 * time.Second)
					select {
					case <-entered:
					default:
						t.Fatal("未领取请求")
					}
					if where == "missing_claim" {
						if err := os.Remove(filepath.Join(s.hncDir, "run", "capture_record.claimed")); err != nil {
							t.Error(err)
						}
					} else {
						ack = recordingAction(t, s, "")
						if ack["stopping"] != true || captureRecordStatus(s.hncDir)["stopping"] != true {
							t.Error("领取中误报已停止", ack)
						}
					}
					close(release)
				}
				advanceRecording(30 * time.Second)
				st := captureRecordStatus(s.hncDir)
				if r.Status()["recording"] != false || st["recording"] != false || len(recordingDownloads(t, s)) != 0 {
					t.Fatal(st, r.Status())
				}
				if where == "missing_claim" && st["state"] != "failed" || where != "missing_claim" && st["state"] != "cancelled" {
					t.Fatal(st)
				}
				t.Logf("回执 %v，30 秒后 %v，无录制导出", ack, st)
			})
		})
	}
}

func TestCaptureRecordDownloadAtRepeatedClock(t *testing.T) {
	root := recordingServer(t).hncDir
	for i := range 2 {
		synctest.Test(t, func(t *testing.T) {
			s := &server{hncDir: root}
			r := runRecording(t, s, func() (string, string) { return "ok", "" })
			recordingAction(t, s, "1")
			advanceRecording(10 * time.Second)
			if i == 0 {
				r.Offer(false, []byte{1, 2, 3, 4}, capture.Event{Kind: capture.EventDNS})
			}
			r.Close()
			r.Close()
			if st := captureRecordStatus(s.hncDir); st["state"] != "saved" || st["recording"] != false {
				t.Fatal(st)
			}
		})
	}
	sizes := recordingDownloads(t, &server{hncDir: root})
	if len(sizes) != 2 || sizes[0] != 24 || sizes[1] != 44 {
		t.Fatal(sizes)
	}
	if !isCaptureRecPcap("rec-20261230-102030.pcap") || isCaptureRecPcap("rec-20261230-102030-2.pcap.interrupted") || isCaptureRecPcap("rec-20261230-102030-x.pcap") {
		t.Fatal("录制下载白名单错误")
	}
	t.Logf("两次同一墙钟独立启动，下载字节数 %v", sizes)
}

// 两个独立进程共享同一套文件。用管道只控制先后，不替代命令或状态通道。
func TestCaptureRecordCancelInOtherProcess(t *testing.T) {
	if n := len(os.Args); n > 2 && os.Args[n-2] == "--recorder-owner" {
		root := os.Args[n-1]
		synctest.Test(t, func(t *testing.T) {
			r := capture.NewRecorder(root, filepath.Join(root, "run"), func() (string, string) {
				_, _ = os.Stdout.WriteString("claimed\n")
				var proceed [1]byte
				if _, err := io.ReadFull(os.Stdin, proceed[:]); err != nil {
					return "disabled", ""
				}
				return "ok", ""
			})
			defer r.Close()
			advanceRecording(10 * time.Second)
			if st := r.Status(); st["state"] != "cancelled" || st["recording"] != false {
				t.Fatal(st)
			}
		})
		return
	}
	s := recordingServer(t)
	recordingAction(t, s, "1")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCaptureRecordCancelInOtherProcess$", "-test.timeout=10s", "--", "--recorder-owner", s.hncDir)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	buf := bufio.NewReader(out)
	if line, err := buf.ReadString('\n'); err != nil || line != "claimed\n" {
		t.Fatal(line, err)
	}
	if st := captureRecordStatus(s.hncDir); st["state"] != "starting" {
		t.Fatal(st)
	}
	if ack := recordingAction(t, s, ""); ack["stopping"] != true || ack["cancelled"] == true {
		t.Fatal(ack)
	}
	if _, err := in.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	_ = in.Close()
	remainder, err := io.ReadAll(buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err, string(remainder))
	}
	if st := captureRecordStatus(s.hncDir); st["state"] != "cancelled" || len(recordingDownloads(t, s)) != 0 {
		t.Fatal(st)
	}
	t.Log("独立进程领取中收到停止，终态已取消，无正式导出")
}

func TestCaptureRecordNewRequestAfterCancelRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := recordingServer(t)
		r := runRecording(t, s, func() (string, string) { return "ok", "" })
		defer r.Close()
		recordingAction(t, s, "1")
		if st := recordingAction(t, s, ""); st["cancelled"] != true {
			t.Fatal(st)
		}

		// 排队时已确认撤销。采集进程写入撤销回执时目录只读，随后恢复。
		dir := filepath.Join(s.hncDir, "run", "capture_rec")
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		advanceRecording(10 * time.Second)
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(s.hncDir, "run", "capture_record.stop")); err != nil {
			t.Fatal("未触发撤销回执补写", err)
		}
		if st := recordingAction(t, s, "2"); st["state"] != "queued" || st["minutes"] != float64(2) {
			t.Fatal(st)
		}
		advanceRecording(20 * time.Second)
		if st := captureRecordStatus(s.hncDir); st["recording"] != true || st["minutes"] != float64(2) {
			t.Fatalf("已确认的新请求被旧撤销回执覆盖 %v", st)
		}
		r.Offer(false, []byte{1, 2, 3, 4}, capture.Event{Kind: capture.EventDNS})
		recordingAction(t, s, "")
		advanceRecording(2 * time.Second)
		if sizes := recordingDownloads(t, s); len(sizes) != 1 || sizes[0] != 44 {
			t.Fatal(sizes)
		}
	})
}

func TestCaptureRecordQueuedAcrossRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := recordingServer(t)
		// 上次暂存文件遗留，运行目录已重建。新命令先于采集进程启动到达。
		dir := filepath.Join(s.hncDir, "exports", ".staging")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		name := "rec-20261230-120000-1.pcap"
		if err := os.WriteFile(filepath.Join(dir, name), []byte{1}, 0600); err != nil {
			t.Fatal(err)
		}
		if st := recordingAction(t, s, "2"); st["state"] != "queued" {
			t.Fatal(st)
		}
		r := runRecording(t, s, func() (string, string) { return "ok", "" })
		defer r.Close()
		advanceRecording(10 * time.Second)
		if b, err := os.ReadFile(filepath.Join(s.hncDir, "exports", name+".interrupted")); err != nil || len(b) != 1 {
			t.Fatal(b, err)
		}
		if st := captureRecordStatus(s.hncDir); st["recording"] != true || st["minutes"] != float64(2) {
			t.Fatalf("旧暂存文件隔离时丢失新请求 %v", st)
		}
		recordingAction(t, s, "")
		advanceRecording(2 * time.Second)
		if sizes := recordingDownloads(t, s); len(sizes) != 1 || sizes[0] != 24 {
			t.Fatal(sizes)
		}
	})
}
