package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

// 模拟主表已替换、派生表暂不可写。失败后旧摘要不再匹配，重试时不能被去重跳过。
func TestM4DeviceGenerationRepair(t *testing.T) {
	m4TestEnv(t)
	r := &m4GoRunner{}
	source := m4DevicesFlat + ".source"
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	matches := func() bool {
		primary, flat := read(m4DevicesJSON), read(m4DevicesFlat)
		return read(source) == fmt.Sprintf("v1 %x %x\n", sha256.Sum256([]byte(primary)), sha256.Sum256([]byte(flat)))
	}
	first := []byte(`{"02:00:00:00:00:01":{"ip":"192.0.2.2"}}`)
	old := []byte("02:00:00:00:00:01\t192.0.2.2\twlan2\n")
	if err := r.publishSnapshot(first, old, false); err != nil || !matches() {
		t.Fatalf("首代未提交 %v", err)
	}
	next := []byte(`{"02:00:00:00:00:02":{"ip":"192.0.2.2"}}`)
	current := []byte("02:00:00:00:00:02\t192.0.2.2\twlan2\n")
	// 用普通文件充当父目录，即使测试进程有写权限也能可靠地触发故障。
	path := m4DevicesFlat
	m4DevicesFlat = path + "/unwritable"
	err := r.publishSnapshot(next, current, false)
	m4DevicesFlat = path
	if err == nil || read(m4DevicesJSON) != string(next) || read(path) != string(old) || matches() {
		t.Fatal("发布失败后仍信任旧代次")
	}
	if err := r.publishSnapshot(next, current, true); err != nil || !matches() || read(path) != string(current) {
		t.Fatalf("重试未修复热点设备表 %v", err)
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if err := r.publishSnapshot(next, current, true); err != nil || !matches() {
		t.Fatalf("丢失代次后未补写 %v", err)
	}
	if err := r.publishSnapshot([]byte("{}"), nil, false); err != nil || !matches() || read(path) != "" {
		t.Fatalf("空表未保持三列协议 %v", err)
	}
}
