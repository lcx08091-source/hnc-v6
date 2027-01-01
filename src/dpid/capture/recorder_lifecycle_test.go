package capture

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
	"testing/synctest"
	"time"
)

func TestRecorderRepeatWallClock(t *testing.T) {
	root := t.TempDir()
	for i := range 2 {
		synctest.Test(t, func(t *testing.T) {
			r := &Recorder{hncDir: root, runDir: t.TempDir()}
			startSessionForTest(t, r, 1)
			if i == 0 {
				r.Offer(false, []byte{1, 2, 3, 4}, fakeDNSEvent())
			}
			r.Stop()
		})
	}
	files, err := filepath.Glob(filepath.Join(root, "exports", "rec-*.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	var sizes []int64
	for _, file := range files {
		fi, err := os.Stat(file)
		if err != nil || !isRecPcapName(filepath.Base(file)) {
			t.Fatal(file, err)
		}
		sizes = append(sizes, fi.Size())
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
	if len(sizes) != 2 || sizes[0] != 24 || sizes[1] != 44 {
		t.Fatalf("重复墙钟下两份录制应分别保留，实际字节数 %v", sizes)
	}
}

func TestRecorderUnreadableRequestNeverStarts(t *testing.T) {
	r := &Recorder{hncDir: t.TempDir(), runDir: t.TempDir()}
	defer r.Stop()
	if err := os.Mkdir(filepath.Join(r.runDir, "capture_record.request"), 0700); err != nil {
		t.Fatal(err)
	}
	r.pollTick()
	if r.Status()["recording"] != false || r.Status()["reason_code"] != "request_unreadable" {
		t.Fatalf("不可读的请求不能按默认时长启动 %v", r.Status())
	}
}

func TestRecorderLateClaim(t *testing.T) {
	for _, age := range []time.Duration{59 * time.Second, time.Minute, 2 * time.Hour} {
		t.Run(age.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				root, run := t.TempDir(), t.TempDir()
				request := filepath.Join(run, "capture_record.request")
				if err := os.WriteFile(request, []byte("1\n"), 0600); err != nil {
					t.Fatal(err)
				}
				// 采集进程暂不可用，按下次轮询时请求实际已等候的时间设置文件时间。
				submitted := time.Now().Add(10*time.Second - age)
				if err := os.Chtimes(request, submitted, submitted); err != nil {
					t.Fatal(err)
				}
				r := NewRecorder(root, run, testRecordingSource)
				defer r.Close()
				synctest.Wait()
				synctest.Sleep(10 * time.Second)
				synctest.Wait()
				st := persistedRecording(t, run)
				if age < time.Minute {
					if st["recording"] != true || st["minutes"] != float64(1) {
						t.Fatal(st)
					}
					return
				}
				if st["recording"] != false || st["reason_code"] != "source_timeout" {
					t.Fatalf("已过期的排队请求仍可生效 %v", st)
				}
				synctest.Sleep(2 * time.Minute)
				synctest.Wait()
				if files, err := filepath.Glob(filepath.Join(root, "exports", "rec-*.pcap")); err != nil || len(files) != 0 {
					t.Fatal(files, err)
				}
			})
		})
	}
}
