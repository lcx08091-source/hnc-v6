package notify

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"hnc.io/dpid/safeexec"
)

// Result 只含预定义文案。命令输出可能含有通知内容或设备信息，禁止透传。
type Result struct {
	Status string `json:"status"`
	Via    string `json:"via"`
	Detail string `json:"detail"`
}

const androidCmd = "/system/bin/cmd"

var notificationTag = regexp.MustCompile(`^hnc_[a-zA-Z0-9_.-]{1,60}$`)

// su 的 -c 只接收常量。数据从标准输入按行读取，原样作为三个独立的参数传给 cmd。
// HNC_POST_NOT_STARTED 只能在调用 cmd 前发出，只有明确未投递才可改走 Root。
const shellPost = `
if [ "$(/system/bin/id -u 2>/dev/null)" != 2000 ] ||
   ! IFS= read -r tag || ! IFS= read -r title || ! IFS= read -r body; then
    echo HNC_POST_NOT_STARTED
    exit 3
fi
echo HNC_SHELL_UID_OK
exec /system/bin/cmd notification post -v -t "$title" "$tag" "$body"
`

type postReceipt struct {
	output   string
	started  bool
	overflow bool
	err      error
}

type transport struct {
	uid int
	su  string
	run func(ctx context.Context, stdin, path string, args ...string) postReceipt
}

// Send 尝试投递一次本机通知。posted 仅表示系统命令找到了通知记录，横幅与
// 通知栏的可见性取决于用户设置和 ROM。调用方不能因未确认而自动重投。
func Send(ctx context.Context, mode, tag, title, body string) Result {
	t := transport{uid: -1, run: runPost}
	if runtime.GOOS == "android" {
		t.uid = os.Geteuid()
		if t.uid == 0 && (mode == "auto" || mode == "shell") {
			for _, path := range []string{"/system/bin/su", "/system/xbin/su", "/sbin/su"} {
				if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0111 != 0 {
					t.su = path
					break
				}
			}
		}
	}
	return t.send(ctx, mode, tag, title, body)
}

func validLine(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) != "" &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

func (t transport) send(ctx context.Context, mode, tag, title, body string) Result {
	via := "shell"
	if mode == "root" {
		via = "root"
	}
	if (mode != "shell" && mode != "auto" && mode != "root") ||
		!notificationTag.MatchString(tag) || !validLine(title, 256) || !validLine(body, 1024) {
		return Result{"failed", via, "通知参数无效，未发送。"}
	}
	if t.uid != 0 && (t.uid != 2000 || mode == "root") {
		return Result{"unavailable", via, "当前环境或运行身份不支持此通道，未发送。"}
	}

	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return Result{"failed", via, "请求已结束，未发送。"}
	}
	if t.uid == 0 {
		if mode != "root" && t.su != "" {
			r := t.run(ctx, tag+"\n"+title+"\n"+body+"\n", t.su, "2000", "-c", shellPost)
			// 未启动或明确未走到 cmd 才允许回退。包括 su 拒绝、无输出在内的
			// 其他模糊结果不尝试第二条路径，避免迟到的通知重复出现。
			notSent := !r.started || (!r.overflow && strings.TrimSpace(r.output) == "HNC_POST_NOT_STARTED")
			if !notSent || ctx.Err() != nil {
				return r.result(ctx, "shell", true)
			}
		}
		if mode == "shell" {
			return Result{"unavailable", "shell", "无法以 Android Shell 身份发送，未发送。"}
		}
		via = "root"
	}
	r := t.run(ctx, "", androidCmd, "notification", "post", "-v", "-t", title, tag, body)
	return r.result(ctx, via, false)
}

func runPost(ctx context.Context, stdin, path string, args ...string) postReceipt {
	cmd := safeexec.Harden(exec.CommandContext(ctx, path, args...), 250*time.Millisecond)
	// 继承 Android 的 BOOTCLASSPATH、ANDROID_* 等启动环境。
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, overflow, err := safeexec.Capture(ctx, cmd, 16<<10, true)
	return postReceipt{string(out), cmd.Process != nil, overflow, err}
}

func (r postReceipt) result(ctx context.Context, via string, verifyShell bool) Result {
	if !r.started {
		return Result{"unavailable", via, "无法启动通知命令，未发送。"}
	}
	if ctx.Err() != nil || errors.Is(r.err, context.DeadlineExceeded) ||
		errors.Is(r.err, context.Canceled) || errors.Is(r.err, exec.ErrWaitDelay) {
		return Result{"unconfirmed", via, "等待系统回执超时或已取消，未重发。"}
	}
	if r.overflow {
		return Result{"unconfirmed", via, "系统回执过长，无法确认，未重发。"}
	}

	var posted, warning, verified bool
	for _, line := range strings.Split(r.output, "\n") {
		s := strings.ToLower(strings.TrimSpace(line))
		switch {
		case s == "hnc_shell_uid_ok":
			verified = true
		// AOSP -v 的确认标记单独占一行。未知格式（如 posted: false）
		// 不可误判成已投递。
		case s == "posted:":
			posted = true
		case strings.HasPrefix(s, "warning:"):
			warning = true
		case strings.Contains(s, "permission deni"), strings.Contains(s, "securityexception"),
			strings.Contains(s, "not permitted"), strings.Contains(s, "not allowed"), strings.Contains(s, "access denied"):
			return Result{"failed", via, "系统拒绝通知请求。"}
		case strings.HasPrefix(s, "usage:"), strings.Contains(s, "unknown command"), strings.Contains(s, "unknown option"),
			strings.Contains(s, "can't find service"), strings.Contains(s, "cmd: not found"):
			return Result{"unavailable", via, "系统不支持此通知命令或服务未就绪。"}
		case strings.HasPrefix(s, "error"), strings.HasPrefix(s, "failed"), strings.HasPrefix(s, "exception"),
			strings.HasPrefix(s, "cmd: failure"), strings.HasPrefix(s, "java.lang."):
			return Result{"failed", via, "通知服务报告错误。"}
		}
	}
	switch {
	case r.err != nil:
		return Result{"failed", via, "通知命令执行失败，未重发。"}
	case warning:
		return Result{"unconfirmed", via, "系统返回警告，未确认投递，请查看通知栏。"}
	case posted && (!verifyShell || verified):
		return Result{"posted", via, "系统已找到通知记录，请下拉通知栏核对。"}
	default:
		return Result{"unconfirmed", via, "未收到明确的系统回执，请下拉通知栏核对。"}
	}
}
