package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// 交互式双向 netem 涉及多次队列、过滤器和归属回读。让 HTTPD 持有同一把
// 跨进程锁并只借给本次受控子进程。命令超时或被取消时，先终止进程组并
// 等待回收，再按原目录与 owner 释放。不会缩短其他 TC 写入者的回收宽限。
func runDelayTC(dir string, args ...string) (int, string) {
	if len(args) < 3 || (args[0] != "set_delay" && args[0] != "remove" && args[0] != "set_limit") {
		return -1, "invalid delay command"
	}
	parent, done := httpCommands.acquire()
	defer done()
	if parent.Err() != nil {
		return 125, "command canceled"
	}
	release, err := acquireNativeDataplaneLock(dir, args[0])
	if err != nil {
		return 12, "TC_ACTION_BUSY=1"
	}
	defer release()
	// 命令执行仍通过统一的进程组、环境白名单和输出大小限制。
	const budget = 20
	ctx, cancel := context.WithTimeout(parent, budget*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", append([]string{filepath.Join(dir, "bin", "tc_manager.sh")}, args...)...))
	cmd.Env = hubAppendAndroidEnv("HNC_DIR="+dir, "HNC="+dir, "PATH="+hncExecPATH, "HNC_TC_LOCK_HELD="+strconv.Itoa(os.Getpid()))
	finish := laneShellExec.begin()
	rc, out := captureHelper(ctx, cmd, budget, 4096)
	if rc != 0 {
		finish(fmt.Errorf("tc_manager.sh %s rc=%d", args[0], rc))
	} else {
		finish(nil)
	}
	return rc, out
}
