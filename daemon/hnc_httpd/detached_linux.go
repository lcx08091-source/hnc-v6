// detached_linux.go · rc3 N-15
// Linux/Android 下用 Setsid 让 detached 子进程成新 session leader.
// 这样即使父进程(httpd) 被 kill, 子进程也继续跑完.

//go:build linux || android

package main

import "syscall"

func detachedSysProcAttr() *syscall.SysProcAttr {
	// Setsid 创建新会话的同时自动使子进程成为新进程组组长(pgid == pid);
	// 注意 Linux 下不可同时置 Setpgid: true, 否则对 session leader 调 setpgid 会报 EPERM。
	return &syscall.SysProcAttr{Setsid: true}
}
