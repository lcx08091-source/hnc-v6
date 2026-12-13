package runfs

import (
	"os"
	"syscall"
)

// SIGKILL 会留下 PID 和 ready 行。用另一独立打开的描述符申请共享锁，
// 只有遇到独占者时才采信记录。成功取得共享锁则立即释放，绝不等待。
func exclusiveHolder(f *os.File) bool {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if err == nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return false
	}
	return err == syscall.EWOULDBLOCK
}
