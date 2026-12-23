//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const moduleRecord = "/data/local/hnc/data/radio_trial.pending"

func absent(path string) bool { _, err := os.Lstat(path); return os.IsNotExist(err) }

func preflight(s string) (pair, string) {
	p, ok := parsePair(s)
	if !ok {
		switch s {
		case "CALL":
			return pair{}, "正在通话，已取消。"
		case "LOCATION":
			return pair{}, "请开启系统定位，测量权限也需可用。"
		case "LOCKED":
			return pair{}, "请在主用户下解锁手机。"
		case "DENIED":
			return pair{}, "系统不允许查询电话服务。"
		case "CHANGED":
			return pair{}, "两张卡或上网卡无法稳定核对。"
		}
		return pair{}, "未取得有效双卡读数。请确认系统版本和电话服务可用。"
	}
	if !p.ready() {
		if p.link != "UP" {
			return pair{}, "上网卡未报告数据已连接。请先确认移动数据可用。"
		}
		return pair{}, "需要两张有效卡，上网卡与默认数据卡一致，并允许 LTE 和 NR。"
	}
	return p, ""
}

func confirm(in io.Reader, slot int) bool {
	code, err := bufio.NewReader(io.LimitReader(in, 6)).ReadString('\n')
	return (slot == 1 || slot == 2) && err == nil && code == fmt.Sprintf("4%d\n", slot)
}

// The parent remains attached to the terminal. The child owns the complete
// write/recovery sequence. Parent loss only cancels observation.
func launch(exe, mode, line string) int {
	events, out, err := os.Pipe()
	if err != nil {
		return 2
	}
	defer events.Close()
	defer out.Close()
	cmd := exec.Command(exe, "_"+mode)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Env = cleanEnv()
	cmd.ExtraFiles = []*os.File{out}
	ctl, err := cmd.StdinPipe()
	if err != nil {
		return 2
	}
	defer ctl.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if cmd.Start() != nil {
		fmt.Println("未能启动独立恢复进程。")
		return 2
	}
	out.Close()
	if _, err = io.WriteString(ctl, line+"\n"); err != nil {
		ctl.Close()
	}
	go func() { <-ctx.Done(); ctl.Close() }()
	if _, err = io.Copy(os.Stdout, events); err != nil {
		ctl.Close()
	}
	if cmd.Wait() == nil {
		return 0
	}
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0 || cmd.ProcessState.ExitCode() == 2 {
		if mode == "trial" && !absent(filepath.Join(rootDir, "pending")) {
			fmt.Println("独立进程异常退出，转入恢复核对。")
			_ = launch(exe, "restore", "restore")
		}
		return 2
	}
	return cmd.ProcessState.ExitCode()
}

func watch(ctx context.Context, in io.Reader) (context.Context, context.CancelFunc) {
	ctx, stop := context.WithCancel(ctx)
	go func() { var b [1]byte; _, _ = in.Read(b[:]); stop() }()
	return ctx, stop
}

func worker(exe, mode string) int {
	syscall.CloseOnExec(3)
	events := os.NewFile(3, "events")
	if events == nil {
		return 2
	}
	defer events.Close()
	for _, f := range []*os.File{events, os.Stdin} {
		if st, err := f.Stat(); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
			return 2
		}
	}
	signal.Ignore(syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
	say := func(s string) { fmt.Fprintln(events, s) }
	r := bufio.NewReaderSize(os.Stdin, 160)
	line, err := r.ReadSlice('\n')
	if err != nil {
		return 2
	}
	text := string(line[:len(line)-1])
	ctx, stop := watch(context.Background(), r)
	defer stop()
	db, err := acquire(rootDir)
	if err != nil {
		say("已有试切在运行或私有目录不可用。请稍后再核对。")
		return 3
	}
	defer db.close()
	if !absent(moduleRecord) {
		say("HNC 模块另有待恢复记录或无法检查，停止操作。")
		return 3
	}
	e, err := db.load()
	if mode == "restore" && os.IsNotExist(err) {
		say("当前没有待恢复记录，未写入。")
		return 0
	}
	if (mode == "trial" && !os.IsNotExist(err)) || (mode == "restore" && err != nil) {
		say("存在未完成、旧版或无法验证的记录，已停止。请用对应版本核对。")
		return 3
	}
	_, b := companion(exe)
	if len(b) == 0 {
		say("内置助手校验失败。")
		return 3
	}
	dex, cleanup, ok := protect(rootDir, b)
	if !ok {
		say("未能保留独立恢复助手。")
		return 3
	}
	defer cleanup()
	c := controller{db: db, say: say, rats: technologies, sample: measure, phone: func(ctx context.Context, op, input string) string { return phoneCall(ctx, dex, op, input) }}
	switch mode {
	case "trial":
		p, ok := parsePair(text)
		if !ok || !p.ready() {
			return 2
		}
		trial, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if c.trial(trial, p) {
			return 0
		}
	case "restore":
		if text != "restore" {
			return 2
		}
		if _, ok := c.recover(e, true); ok {
			return 0
		}
	}
	if !absent(db.path) {
		say("未能核销恢复记录。保持原卡，结束通话后尽快加 --restore 核对。")
		say("若仍未恢复，请在系统设置核对原数据卡的 5G 开关。勿反复试切。")
		return 4
	}
	return 3
}

func main() {
	if runtime.GOOS != "android" || runtime.GOARCH != "arm64" || os.Geteuid() != 0 || len(os.Args) != 2 {
		os.Exit(2)
	}
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	mode, child := strings.CutPrefix(os.Args[1], "_")
	if mode != "trial" && mode != "restore" {
		os.Exit(2)
	}
	if child {
		os.Exit(worker(exe, mode))
	}
	if mode == "restore" {
		os.Exit(launch(exe, mode, "restore"))
	}
	if !absent(moduleRecord) || !absent(filepath.Join(rootDir, "pending")) {
		fmt.Println("检测到未完成记录或无法检查。请先用对应版本恢复，未开始试切。")
		os.Exit(3)
	}
	dex, _ := companion(exe)
	if dex == "" {
		fmt.Println("助手完整性验证失败。")
		os.Exit(2)
	}
	fmt.Println("不查手机号、IMEI、IMSI，不显示订阅编号、小区、频点、PCI 或原始日志。")
	p, msg := preflight(phoneCall(context.Background(), dex, "read", ""))
	if msg != "" {
		fmt.Println(msg, "未改动网络。")
		os.Exit(3)
	}
	fmt.Printf("系统上网卡为卡 %d。仅临时关闭该卡 5G 许可，保留 LTE。请确认上网卡一致。\n", p.active)
	fmt.Printf("确认无通话、无共享或远程依赖，请输入 4%d 后回车。其他输入取消 ↓\n", p.active)
	start := time.Now()
	if !confirm(os.Stdin, p.active) || time.Since(start) > 90*time.Second || time.Now().Unix()-start.Unix() > 90 {
		fmt.Println("已取消，未改动网络。")
		return
	}
	os.Exit(launch(exe, mode, p.line()))
}
