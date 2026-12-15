package notify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTransportRoutesOnce(t *testing.T) {
	const su = "/system/bin/su"
	ok := postReceipt{started: true, output: "HNC_SHELL_UID_OK\nposting:\n  Notification(...)\nposted: \n  NotificationRecord(...)"}
	noUID := postReceipt{started: true, output: "HNC_POST_NOT_STARTED\n", err: errors.New("exit status 3")}
	for _, tc := range []struct {
		name, mode  string
		uid         int
		su          string
		drop        postReceipt
		paths       []string
		status, via string
	}{
		{"auto", "auto", 0, su, ok, []string{su}, "posted", "shell"},
		{"root", "root", 0, su, ok, []string{androidCmd}, "posted", "root"},
		{"adb", "auto", 2000, su, ok, []string{androidCmd}, "posted", "shell"},
		{"adb-no-root", "root", 2000, su, ok, nil, "unavailable", "root"},
		{"no-escalation", "auto", 10001, su, ok, nil, "unavailable", "shell"},
		{"shell-missing", "shell", 0, "", ok, nil, "unavailable", "shell"},
		{"auto-missing", "auto", 0, "", ok, []string{androidCmd}, "posted", "root"},
		{"shell-no-uid", "shell", 0, su, noUID, []string{su}, "unavailable", "shell"},
		{"auto-no-uid", "auto", 0, su, noUID, []string{su, androidCmd}, "posted", "root"},
		{"no-start", "auto", 0, su, postReceipt{err: os.ErrNotExist}, []string{su, androidCmd}, "posted", "root"},
		{"no-receipt", "auto", 0, su, postReceipt{started: true}, []string{su}, "unconfirmed", "shell"},
		{"missing-uid-marker", "auto", 0, su, postReceipt{started: true, output: "posted:\n"}, []string{su}, "unconfirmed", "shell"},
		{"late", "auto", 0, su, postReceipt{started: true, err: context.DeadlineExceeded}, []string{su}, "unconfirmed", "shell"},
		{"denied", "auto", 0, su, postReceipt{started: true, output: "Permission denied"}, []string{su}, "failed", "shell"},
		{"ambiguous", "auto", 0, su, postReceipt{started: true, output: "HNC_POST_NOT_STARTED\nposting:\n"}, []string{su}, "unconfirmed", "shell"},
		{"truncated", "auto", 0, su, postReceipt{started: true, output: noUID.output, overflow: true}, []string{su}, "unconfirmed", "shell"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tag, title, body = "hnc_alert", "HNC 提醒", "设备信息请在 HNC 中查看。"
			var paths []string
			sender := transport{uid: tc.uid, su: tc.su, run: func(ctx context.Context, in, path string, args ...string) postReceipt {
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 8*time.Second {
					t.Fatal("unbounded command")
				}
				paths = append(paths, path)
				if path == su {
					if !slices.Equal(args, []string{"2000", "-c", shellPost}) || in != tag+"\n"+title+"\n"+body+"\n" {
						t.Fatal("unexpected su arguments or input")
					}
					return tc.drop
				}
				if in != "" || !slices.Equal(args, []string{"notification", "post", "-v", "-t", title, tag, body}) {
					t.Fatal("unexpected cmd arguments or input")
				}
				return postReceipt{started: true, output: "posting:\nposted:\n"}
			}}
			got := sender.send(t.Context(), tc.mode, tag, title, body)
			if got.Status != tc.status || got.Via != tc.via || !slices.Equal(paths, tc.paths) {
				t.Fatalf("result=%+v paths=%q", got, paths)
			}
		})
	}
}

func TestTransportClassifiesPrivateReceipt(t *testing.T) {
	for _, tc := range []struct {
		out  string
		err  error
		want string
	}{
		{"  posted: \r\n  NotificationRecord(...)", nil, "posted"},
		{"posted: false", nil, "unconfirmed"},
		{"posting:\n  Notification(...)", nil, "unconfirmed"},
		{"posting:\nwarning: couldn't find notification after enqueueing", nil, "unconfirmed"},
		{"warning: no record\nposted:", nil, "unconfirmed"},
		{"Error occurred. Check logcat for details.", nil, "failed"},
		{"cmd: Failure calling service notification: Broken pipe", nil, "failed"},
		{"java.lang.SecurityException: access denied", nil, "failed"},
		{"posted:\nPermission Denial", nil, "failed"},
		{"posted:", errors.New("private-test-value"), "failed"},
		{"posted:", exec.ErrWaitDelay, "unconfirmed"},
		{"Unknown option: -v", nil, "unavailable"},
		{"cmd: Can't find service: notification", nil, "unavailable"},
	} {
		r := postReceipt{started: true, output: "private-test-value\n" + tc.out, err: tc.err}
		got := r.result(t.Context(), "root", false)
		encoded, err := json.Marshal(got)
		if got.Status != tc.want || got.Detail == "" || err != nil || strings.Contains(string(encoded), "private-test-value") {
			t.Errorf("%q: result=%s err=%v", tc.out, encoded, err)
		}
	}
}

func TestTransportCanceledDuringDrop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	attempts := 0
	sender := transport{uid: 0, su: "/fake/su", run: func(context.Context, string, string, ...string) postReceipt {
		attempts++
		cancel()
		return postReceipt{started: true, output: "HNC_POST_NOT_STARTED\n", err: context.Canceled}
	}}
	got := sender.send(ctx, "auto", "hnc_1", "title", "body")
	if attempts != 1 || got.Via != "shell" || got.Status != "unconfirmed" {
		t.Fatalf("unexpected attempts=%d result=%+v", attempts, got)
	}
}

func TestTransportRejectsBeforeLaunch(t *testing.T) {
	sender := transport{uid: 0, su: "/fake/su", run: func(context.Context, string, string, ...string) postReceipt {
		t.Fatal("unexpected execution")
		return postReceipt{}
	}}
	for _, invalid := range [][4]string{
		{"invalid", "hnc_1", "title", "body"},
		{"shell", "-flag", "title", "body"},
		{"shell", "hnc_x\n", "title", "body"},
		{"shell", "hnc_" + strings.Repeat("a", 61), "title", "body"},
		{"root", "hnc_1", "title\nnew", "body"},
		{"auto", "hnc_1", "title", "body\r"},
		{"shell", "hnc_1", "title", "x\x00y"},
		{"shell", "hnc_1", "title", "\xff"},
		{"root", "hnc_1", "  ", "body"},
		{"root", "hnc_1", strings.Repeat("a", 257), "body"},
		{"root", "hnc_1", "title", strings.Repeat("a", 1025)},
	} {
		if got := sender.send(t.Context(), invalid[0], invalid[1], invalid[2], invalid[3]); got.Status != "failed" {
			t.Fatalf("accepted invalid input: %+v", got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := sender.send(ctx, "auto", "hnc_1", "title", "body"); got.Status != "failed" {
		t.Fatalf("canceled request: %+v", got)
	}
	if runtime.GOOS != "android" {
		if got := Send(t.Context(), "auto", "hnc_1", "title", "body"); got.Status != "unavailable" {
			t.Fatalf("host sender: %+v", got)
		}
	}
}

func TestTransportStaticScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux shell fixture only")
	}
	// 只运行测试替身。实测读入的消息未被解释为命令，身份错误或短读时也未调用 cmd。
	dir := t.TempDir()
	t.Setenv("MOCK_DIR", dir)
	t.Setenv("BOOTCLASSPATH", "fixture")
	for name, fixture := range map[string]string{
		"id": `[ "$1" = -u ] && echo "$MOCK_UID"`,
		"cmd": `[ "$BOOTCLASSPATH" = fixture ] || exit 8
printf '%s\0' "$@"
`,
	} {
		if err := os.WriteFile(dir+"/"+name, []byte("#!/bin/sh\n"+fixture+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	fixture := strings.NewReplacer("/system/bin/id", `"$MOCK_DIR/id"`, "/system/bin/cmd", `"$MOCK_DIR/cmd"`).Replace(shellPost)
	title, body := "  A '$MOCK_UID' * \\ ", "B \"$(echo changed)\" `echo hello` \\  "
	in := "hnc_1\n" + title + "\n" + body + "\n"
	t.Setenv("MOCK_UID", "2000")
	got := runPost(t.Context(), in, "/bin/sh", "-c", fixture)
	want := "HNC_SHELL_UID_OK\nnotification\x00post\x00-v\x00-t\x00" + title + "\x00hnc_1\x00" + body + "\x00"
	if got.err != nil || got.output != want {
		t.Fatalf("transport changed argv: %+v", got)
	}
	for _, tc := range [][2]string{{"0", in}, {"2000", "hnc_1\ntitle\n"}} {
		t.Setenv("MOCK_UID", tc[0])
		if r := runPost(t.Context(), tc[1], "/bin/sh", "-c", fixture); r.err == nil || r.output != "HNC_POST_NOT_STARTED\n" {
			t.Fatalf("unexpected attempt: %+v", r)
		}
	}
}

func TestTransportBoundedCommand(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux shell fixture only")
	}
	r := runPost(t.Context(), "", "/bin/sh", "-c", "printf '%20000s' x >&2")
	if !r.started || !r.overflow || len(r.output) != 16<<10 || r.err != nil {
		t.Fatalf("overflow=%t captured=%d err=%v", r.overflow, len(r.output), r.err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	r = runPost(ctx, "", "/bin/sh", "-c", "exec sleep 10")
	if !r.started || r.err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) || time.Since(start) > 2*time.Second || r.result(ctx, "shell", false).Status != "unconfirmed" {
		t.Fatalf("timeout failed: %+v", r)
	}
}
