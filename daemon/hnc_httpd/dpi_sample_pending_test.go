package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDPIStartupWaitsForRestore(t *testing.T) {
	s, now, _, _ := sampleFixture(t)
	dir := s.hncDir
	st := startupFor(dir)
	t.Cleanup(func() { clearSampleStores(dir) })
	if _, err := stageBackupTransaction(filepath.Join(dir, "data"), map[string][]byte{"startup_fp.json": []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if err := st.learnOnce(now); err == nil {
		t.Fatal("恢复待处理期间仍提交了学习结果")
	}
	if _, err := os.Stat(startupPath(dir)); !os.IsNotExist(err) || st.cursor.Offset != 0 {
		t.Fatalf("恢复待处理期间创建了模型或移动了游标 %v %+v", err, st.cursor)
	}
	if err := recoverInterruptedBackup(dir); err != nil {
		t.Fatal(err)
	}
	if err := st.learnOnce(now); err != nil || st.stats.SamplesRead != 1 {
		t.Fatalf("解除恢复后未准确学习 %v %+v", err, st.stats)
	}
}
