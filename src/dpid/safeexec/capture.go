package safeexec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
)

// Capture 持续读取命令输出，无论输出量多大，都只保留指定长度的前缀。
// 调用方已用 Harden 隔离进程组。这里单独创建管道，
// 以便在父进程异常退出后仍能检测到持有管道的后代进程。
// 父进程退出码非零时，exec.Cmd.Wait 会隐藏 ErrWaitDelay。
// combined=false 时，标准错误写入调用方指定的文件或 /dev/null。
func Capture(ctx context.Context, cmd *exec.Cmd, limit int, combined bool) (out []byte, overflow bool, err error) {
	if limit < 1 || cmd == nil || cmd.Stdout != nil || combined && cmd.Stderr != nil || cmd.WaitDelay <= 0 {
		return nil, false, errors.New("invalid bounded command")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	cmd.Stdout = w
	if combined {
		cmd.Stderr = w
	}
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		return nil, false, err
	}
	buf := prefixBuffer{limit: limit}
	done := make(chan error, 1)
	go func() { _, readErr := io.Copy(&buf, r); done <- readErr }()
	waitErr := cmd.Wait()
	// Wait 已回收直接子进程。辅助命令退出后，
	// 后代进程仍可能继续输出，或仅保持管道打开。
	select {
	case readErr := <-done:
		return buf.Bytes(), buf.overflow, errors.Join(waitErr, readErr)
	default:
	}
	timer := time.NewTimer(cmd.WaitDelay)
	defer timer.Stop()
	select {
	case readErr := <-done:
		return buf.Bytes(), buf.overflow, errors.Join(waitErr, readErr)
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = exec.ErrWaitDelay
	}
	_ = KillGroup(cmd)
	// 先给已终止的后代进程留出关闭描述符的时间。
	// 若组外进程仍持有管道，再强制关闭本端。
	forceClose := time.NewTimer(200 * time.Millisecond)
	defer forceClose.Stop()
	select {
	case <-done:
	case <-forceClose.C:
		_ = r.Close()
		<-done
	}
	return buf.Bytes(), buf.overflow, errors.Join(waitErr, err)
}

type prefixBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *prefixBuffer) Bytes() []byte { return b.buf.Bytes() }

func (b *prefixBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := b.limit - b.buf.Len(); n > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	_, _ = b.buf.Write(p)
	return n, nil
}
