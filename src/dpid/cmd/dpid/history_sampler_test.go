package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/output"
)

func TestShortHistoryCaptureStop620(t *testing.T) {
	root := t.TempDir()
	run := filepath.Join(root, "run")
	if err := os.Mkdir(run, 0700); err != nil {
		t.Fatal(err)
	}
	oldDir, oldReader := output.HistoryDir, actReader
	t.Cleanup(func() { output.HistoryDir, actReader = oldDir, oldReader })
	hist := initHistoryStorage(run)
	actReader = activity.NewReader(run)
	sw := output.NewWriter(filepath.Join(run, "dpi_state.json"), "test")
	var group sync.WaitGroup
	stop := startHistorySampler(sw, nil, &group)
	n := time.Now()
	names := output.NewIPNameTable()
	sw.SetIPNameTable(names)
	const host = "upos-sz-mirrorcos.bilivideo.com"
	names.RecordDNS(host, []string{"203.0.113.10"}, 300, n)
	sw.RecordDNS("aa:bb:cc:dd:ee:02", "192.168.43.10", "192.168.43.1", host, n)
	sw.RecordFlow("aa:bb:cc:dd:ee:02", "192.168.43.10", "203.0.113.10", false, 443, 12345, true, n)
	stop()
	stop()
	done := make(chan struct{})
	go func() { group.Wait(); close(done) }()
	select {
	case <-time.After(1200 * time.Millisecond):
		t.Fatal("历史采样未在退出预算内完成")
	case <-done:
	}
	files, err := filepath.Glob(filepath.Join(hist, "stats.*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("样本文件 %v，错误 %v", files, err)
	}
	data, err := os.ReadFile(files[0])
	var got struct{ TX uint64 }
	if err != nil || json.Unmarshal(data, &got) != nil || got.TX != 12345 {
		t.Fatalf("关停样本 %q %v", data, err)
	}
}
