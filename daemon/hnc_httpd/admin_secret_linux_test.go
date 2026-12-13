package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestLocalAdminRotationNoStaleStamp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, localAdminSecretRelPath)
	s := newServer(dir)
	r := httptest.NewRequest("GET", "/api/config", nil)
	accept := func(value string) bool {
		r.Header.Set("X-HNC-Local-Admin", value)
		return s.checkLocalAdminSecret(r)
	}
	first, second := strings.Repeat("0", 64), strings.Repeat("f", 64)
	writeFileT(t, p, first)
	st, err := os.Stat(p)
	if err != nil || !s.localAdminSecretExists() || !accept(first) {
		t.Fatal("初始本机密钥不可用", err)
	}
	writeFileT(t, p+".new", second)
	if err := os.Chtimes(p+".new", st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p+".new", p); err != nil {
		t.Fatal(err)
	}
	if accept(first) || !accept(second) {
		t.Error("同大小同时间原子轮换后仍接受旧密钥")
	}
	writeFileT(t, p, first)
	if err := os.Chtimes(p, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if accept(second) || !accept(first) {
		t.Error("原地更新后仍接受旧密钥")
	}
	if err := os.Rename(p, p+".external"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".external", p); err != nil {
		t.Fatal(err)
	}
	if s.localAdminSecretExists() || accept(first) {
		t.Error("接受链接密钥")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0600); err != nil {
		t.Fatal(err)
	}
	if s.localAdminSecretExists() || accept(first) {
		t.Error("接受管道密钥")
	}
	if err := os.Rename(filepath.Dir(p), dir+"/external"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+"/external", dir+"/run"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, p, first)
	if s.localAdminSecretExists() || accept(first) {
		t.Error("接受运行目录链接")
	}
}
