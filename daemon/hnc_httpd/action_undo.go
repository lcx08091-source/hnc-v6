package main

import (
	"crypto/rand"
	"os"
)

// 撤销只针对刚发布的那一版文件。内存中每类配置只保留一条记录，进程重启即失效。
// 在各自的写锁内记录原子替换后的文件身份，恢复备份、外部替换或同秒重写都须重新确认。
type undoVersion struct {
	token string
	file  os.FileInfo
}

func rememberUndoVersion(path string) undoVersion {
	file, err := os.Lstat(path)
	if err != nil || !file.Mode().IsRegular() {
		return undoVersion{}
	}
	return undoVersion{token: rand.Text(), file: file}
}

func (v undoVersion) matches(path, token string) bool {
	if token == "" || token != v.token || v.file == nil {
		return false
	}
	current, err := os.Lstat(path)
	return err == nil && os.SameFile(v.file, current) && v.file.ModTime().Equal(current.ModTime()) && v.file.Size() == current.Size()
}

func undoConflict() actionResp {
	return actionResp{Error: "conflict", Status: actionStatusFailed, Detail: "配置已变化或撤销已失效，请刷新核对"}
}
