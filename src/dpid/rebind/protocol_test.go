package rebind

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func install(t *testing.T, r Runtime, pid int, name, binary string) {
	t.Helper()
	put(t, filepath.Join(r.RunDir, name), strconv.Itoa(pid)+"\n")
	path := filepath.Join(filepath.Dir(r.RunDir), "bin", binary)
	if err := os.WriteFile(path, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(r.ProcRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (Runtime, Session) {
	t.Helper()
	root := t.TempDir()
	r := Runtime{RunDir: filepath.Join(root, "run"), ProcRoot: filepath.Join(root, "proc"), IfIndex: func(s string) int {
		if s == "ap0" {
			return 23
		}
		return 0
	}}
	for _, d := range []string{r.RunDir, r.ProcRoot, filepath.Join(root, "bin")} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	install(t, r, os.Getpid(), "dpid.pid", "hnc_dpid")
	sess, err := r.Announce()
	if err != nil {
		t.Fatal(err)
	}
	return r, sess
}

func TestRebindSessionGenerationAndSupervisor(t *testing.T) {
	r, sess := fixture(t)
	check := func(want string) {
		t.Helper()
		if got := r.Send(context.Background(), NewID(), "auto"); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	r.Retire(sess)
	check(Unsupported)
	next, err := r.Announce()
	if err != nil {
		t.Fatal(err)
	}
	r.Retire(sess)
	if _, reason := r.session(); reason != "" {
		t.Fatal("old process retired new session", reason)
	}
	req := Ticket{Session: sess, ID: NewID(), Created: time.Now().UnixMilli(), Target: "ap0"}
	if err := r.write(RequestFile, req); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Pending(next); ok {
		t.Fatal("replayed request across daemon restart")
	}
	req.Session = next
	for _, offset := range []time.Duration{-2 * RequestTimeout, time.Minute} {
		req.Created = time.Now().Add(offset).UnixMilli()
		if err := r.write(RequestFile, req); err != nil {
			t.Fatal(err)
		}
		if _, ok := r.Pending(next); ok {
			t.Fatal("accepted expired/future request")
		}
	}
	// 同名但文件身份不同的进程不能接收请求。
	exe := filepath.Join(r.ProcRoot, strconv.Itoa(os.Getpid()), "exe")
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	put(t, exe, "foreign")
	check("unverified_process")
	if err := os.Remove(filepath.Join(r.RunDir, "dpid.pid")); err != nil {
		t.Fatal(err)
	}
	check(Unavailable)
	install(t, r, 90000000, "dpid_guard.pid", "hnc_launcher")
	choice := filepath.Join(r.RunDir, "dpid_launcher.choice")
	put(t, choice, "direct")
	check(Unavailable)
	put(t, choice, "launcher")
	check(Waiting)
	put(t, choice, "broken")
	check("invalid_choice")
	install(t, r, 90000001, "watchdog.pid", "hnc_watchdog")
	put(t, choice, "direct")
	check(Waiting)
	if _, err := os.Stat(filepath.Join(r.RunDir, "dpid.pid")); !os.IsNotExist(err) {
		t.Fatal("PID file recreated")
	}
}

func awaitTicket(t *testing.T, r Runtime, s Session) Ticket {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if req, ok := r.Pending(s); ok {
			return req
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing request")
	return Ticket{}
}

func TestRebindOneWriterAndTimeoutCleanup(t *testing.T) {
	r, sess := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan string, 1)
	go func() { result <- r.Send(ctx, NewID(), "auto") }()
	req := awaitTicket(t, r, sess)
	if got := r.Send(ctx, NewID(), "ap0"); got != Busy {
		t.Fatal("overlapping submission:", got)
	}
	if now, ok := r.Pending(sess); !ok || now != req {
		t.Fatal("busy path overwrote first ticket")
	}
	cancel()
	if got := <-result; got != Timeout {
		t.Fatal("cancel:", got)
	}
	if err := r.Reply(Receipt{Ticket: req, Result: Bound}); err == nil {
		t.Fatal("late reply accepted")
	}
	if _, err := os.Lstat(filepath.Join(r.RunDir, RequestFile)); !os.IsNotExist(err) {
		t.Fatal("cancelled request retained")
	}
	go func() { result <- r.Send(context.Background(), NewID(), "auto") }()
	req = awaitTicket(t, r, sess)
	if err := r.Reply(Receipt{Ticket: req, Result: "open_failed"}); err != nil {
		t.Fatal(err)
	}
	if got := <-result; got != "open_failed" {
		t.Fatal("resubmission:", got)
	}
}

func TestRebindFreshStateAndLiveIndexRequired(t *testing.T) {
	r, sess := fixture(t)
	start := time.Now()
	id := NewID()
	valid := Receipt{Ticket: Ticket{Session: sess, ID: id, Target: "ap0", Created: start.UnixMilli()}, Result: Bound, Iface: "ap0", IfIndex: 23}
	state := filepath.Join(r.RunDir, "dpi_state.json")
	observed := func(mode, name string, at int64) {
		put(t, state, fmt.Sprintf(`{"mode":%q,"interface":%q,"generated_at":%d}`, mode, name, at))
	}
	verify := func(ack Receipt, want string) {
		t.Helper()
		if err := r.write(ackFile, ack); err != nil {
			t.Fatal(err)
		}
		if got := r.Verify(id, "ap0", start).Result; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	verify(valid, "unverified_state")
	observed("ok", "ap0", start.Unix()-1)
	verify(valid, "unverified_state")
	observed("ok", "ap0", start.Unix()+60)
	verify(valid, "unverified_state")
	observed("blind", "ap0", start.Unix())
	verify(valid, "unverified_state")
	observed("ok", "ap1", start.Unix())
	verify(valid, "unverified_state")
	observed("ok", "ap0", start.Unix())
	verify(valid, Bound)
	wrong := valid
	wrong.IfIndex = 22
	verify(wrong, WrongIface)
	wrong = valid
	wrong.Iface = "ap1"
	verify(wrong, WrongIface)
	wrong = valid
	wrong.Epoch = NewID()
	verify(wrong, "daemon_changed")
	wrong = valid
	wrong.ID = NewID()
	verify(wrong, "unverified_response")
	wrong = valid
	wrong.Created--
	verify(wrong, "expired_response")
	if err := os.Remove(filepath.Join(r.RunDir, "dpid.pid")); err != nil {
		t.Fatal(err)
	}
	verify(valid, "daemon_changed")
}

func TestRebindRejectsSpecialFilesWithoutWaiting(t *testing.T) {
	for _, name := range []string{readyFile, RequestFile, ackFile, "dpid.pid", "dpi_rebind.dispatch.lock"} {
		t.Run(name, func(t *testing.T) {
			r, _ := fixture(t)
			path := filepath.Join(r.RunDir, name)
			_ = os.Remove(path)
			if err := syscall.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			got := r.Send(context.Background(), NewID(), "ap0")
			if got == Bound || time.Since(start) >= time.Second {
				t.Fatal("blocked or accepted FIFO", got)
			}
			if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
				t.Fatal("special file removed or replaced")
			}
		})
	}
}

func TestRebindMalformedInputNeverCreatesRequest(t *testing.T) {
	r, _ := fixture(t)
	for _, target := range []string{"", " ap0", "-x", ".", "..", "wifi\nap1", "rm/1", "ap0:0", "abcdefghijklmnop"} {
		if got := r.Send(context.Background(), NewID(), target); got != "invalid_request" {
			t.Fatalf("%q: %s", target, got)
		}
	}
	if got := r.Send(context.Background(), "bad-id", "auto"); got != "invalid_request" {
		t.Fatal(got)
	}
	if _, err := os.Stat(filepath.Join(r.RunDir, RequestFile)); !os.IsNotExist(err) {
		t.Fatal("invalid input wrote request")
	}
}

func TestRebindRejectsAmbiguousReceipts620(t *testing.T) {
	for _, mode := range []string{"重复结果", "重复状态", "回执硬链", "状态硬链", "读取后进程换代"} {
		t.Run(mode, func(t *testing.T) {
			r, sess := fixture(t)
			start := time.Now()
			id := NewID()
			ack := Receipt{Ticket: Ticket{Session: sess, ID: id, Target: "ap0", Created: start.UnixMilli()}, Result: Bound, Iface: "ap0", IfIndex: 23}
			if err := r.write(ackFile, ack); err != nil {
				t.Fatal(err)
			}
			ackPath, state := filepath.Join(r.RunDir, ackFile), filepath.Join(r.RunDir, "dpi_state.json")
			put(t, state, fmt.Sprintf(`{"mode":"ok","interface":"ap0","generated_at":%d}`, start.Unix()))
			if got := r.Verify(id, "ap0", start); got.Result != Bound {
				t.Fatalf("对照失败 %+v", got)
			}
			switch mode {
			case "重复结果", "重复状态":
				path, field := ackPath, `"Result":"wrong_iface",`
				if mode == "重复状态" {
					path, field = state, `"mode":"blind",`
				}
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				put(t, path, "{"+field+string(b[1:]))
			case "回执硬链", "状态硬链":
				path := ackPath
				if mode == "状态硬链" {
					path = state
				}
				if err := os.Link(path, path+".alias"); err != nil {
					t.Fatal(err)
				}
			case "读取后进程换代":
				r.IfIndex = func(name string) int {
					newSess := sess
					newSess.Epoch = NewID()
					if err := r.write(readyFile, newSess); err != nil {
						t.Fatal(err)
					}
					return 23
				}
			}
			if got := r.Verify(id, "ap0", start); got.Result == Bound {
				t.Error("不完整或已失效的证据不能确认成功")
			}
		})
	}
}
