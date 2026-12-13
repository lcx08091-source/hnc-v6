package output

import (
	"errors"
	"os"
	"syscall"
)

// UpdateStudioPoke 保留既有“创建请求文件、删除表示已处理”的协议。
// HTTPD 是单写者，传入 nil 发表请求。DPID 处理后持原文件信息进入，
// 只有当前仍是同一请求才可删除。锁只覆盖检查与替换，不跨越采样、同步或等待。
func UpdateStudioPoke(path string, expected os.FileInfo, apply func() error) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) && expected == nil {
		return apply()
	}
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("同步请求不是普通文件")
	}
	unlock, err := lockStudioFile(f, false)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := os.Lstat(path)
	if os.IsNotExist(err) && expected == nil {
		return apply()
	}
	if err != nil {
		return err
	}
	if !os.SameFile(st, current) || expected != nil && (!os.SameFile(current, expected) || !current.ModTime().Equal(expected.ModTime())) {
		return errors.New("同步请求已更新")
	}
	return apply()
}
