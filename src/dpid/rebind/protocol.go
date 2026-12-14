// Package rebind 仅向当前 dpid 发送一次性重绑请求。进程启停、热点探测和采集授权由各自原有入口负责。
package rebind

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

const (
	RequestFile    = "dpi_rebind.request"
	readyFile      = "dpi_rebind.ready"
	ackFile        = "dpi_rebind.ack"
	Bound          = "bound"
	Idle           = "hotspot_idle"
	Disabled       = "disabled"
	Unsupported    = "unsupported"
	Waiting        = "supervisor_waiting"
	Busy           = "busy"
	WrongIface     = "wrong_iface"
	Unavailable    = "service_unavailable"
	Timeout        = "timeout"
	RequestTimeout = 4 * time.Second
)

type Runtime struct {
	RunDir string
	// 测试用例可注入隔离进程表和接口查询。
	ProcRoot string
	IfIndex  func(string) int
}

type Session struct {
	PID   int
	Epoch string
}

type Ticket struct {
	Session
	ID, Target string
	Created    int64 // Unix 毫秒
}

type Receipt struct {
	Ticket
	Result, Iface string
	IfIndex       int
}

func NewID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(buf[:])
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func ValidTarget(name string) bool {
	if name == "" || len(name) >= syscall.IFNAMSIZ || name[0] == '-' || name[0] == '.' || strings.Contains(name, "..") {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (r Runtime) Index(name string) int {
	if !ValidTarget(name) || name == "auto" {
		return 0
	}
	if r.IfIndex != nil {
		return r.IfIndex(name)
	}
	dev, err := net.InterfaceByName(name)
	if err != nil || dev.Flags&net.FlagUp == 0 {
		return 0
	}
	return dev.Index
}

func (r Runtime) dirOK() bool {
	if !filepath.IsAbs(r.RunDir) || filepath.Base(r.RunDir) != "run" || filepath.Clean(r.RunDir) != r.RunDir {
		return false
	}
	for _, path := range []string{r.RunDir, filepath.Dir(r.RunDir)} {
		if s, err := os.Lstat(path); err != nil || !s.IsDir() {
			return false
		}
	}
	return true
}

// 只读有界普通文件。避免管道阻塞启动、采集或 HTTPD，原子替换保证同一文件快照。
func (r Runtime) read(name string, limit int64) ([]byte, error) {
	if !r.dirOK() {
		return nil, os.ErrInvalid
	}
	path := filepath.Join(r.RunDir, name)
	// 上一次回执可能恰好被新回执替换，状态也会随采样更新。
	// 只读取稳定的新快照，请求、进程和会话文件仍按单一快照处理。
	if name == ackFile || name == "dpi_state.json" {
		return runfs.ReadPublished(path, limit)
	}
	return runfs.ReadRegular(path, limit)
}

func (r Runtime) readJSON(name string, v any) error {
	b, err := r.read(name, 1024)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (r Runtime) write(name string, data any) error {
	if !r.dirOK() {
		return os.ErrInvalid
	}
	path := filepath.Join(r.RunDir, name)
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() || err != nil && !os.IsNotExist(err) {
		return os.ErrInvalid
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return runfs.WriteAtomic(path, b, 0600, false)
}

// Announce 在取得单实例锁并完成 inotify 注册后发布。每次启动生成新随机数，即使 PID 被复用也拒绝旧请求。
func (r Runtime) Announce() (Session, error) {
	sess := Session{PID: os.Getpid(), Epoch: NewID()}
	if !validID(sess.Epoch) {
		return Session{}, os.ErrInvalid
	}
	return sess, r.write(readyFile, sess)
}

func (r Runtime) Retire(sess Session) {
	var live Session
	if r.readJSON(readyFile, &live) == nil && live == sess {
		_ = os.Remove(filepath.Join(r.RunDir, readyFile))
	}
}

func (r Runtime) Pending(sess Session) (Ticket, bool) {
	var req Ticket
	if r.readJSON(RequestFile, &req) != nil || sess != req.Session || !validID(req.ID) || !ValidTarget(req.Target) {
		return Ticket{}, false
	}
	age := time.Since(time.UnixMilli(req.Created))
	return req, age >= 0 && age <= RequestTimeout
}

func (r Runtime) Reply(receipt Receipt) error {
	req, ok := r.Pending(receipt.Session)
	if !ok || req != receipt.Ticket {
		return os.ErrInvalid
	}
	return r.write(ackFile, receipt)
}

func (r Runtime) ownedPID(name, binary string) (int, error) {
	data, err := r.read(name, 32)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(data))
	pid, err := strconv.Atoi(s)
	if err != nil || pid <= 1 || pid > 1<<31-1 || strconv.Itoa(pid) != s {
		return 0, os.ErrInvalid
	}
	root := r.ProcRoot
	if root == "" {
		root = "/proc"
	}
	exe, err := os.Stat(filepath.Join(root, s, "exe"))
	if err != nil {
		return 0, err
	}
	bin := filepath.Join(filepath.Dir(r.RunDir), "bin")
	if fi, err := os.Lstat(bin); err != nil || !fi.IsDir() {
		return 0, os.ErrInvalid
	}
	file, err := os.Lstat(filepath.Join(bin, binary))
	if err != nil || !file.Mode().IsRegular() || file.Mode()&0111 == 0 || !os.SameFile(exe, file) {
		return 0, os.ErrInvalid
	}
	return pid, nil
}

func (r Runtime) missingService() string {
	b, err := r.read("dpid_launcher.choice", 32)
	if err != nil && !os.IsNotExist(err) {
		return "invalid_choice"
	}
	choice := strings.TrimSpace(string(b))
	if choice != "" && choice != "direct" && choice != "launcher" {
		return "invalid_choice"
	}
	if _, err := r.ownedPID("watchdog.pid", "hnc_watchdog"); err == nil {
		return Waiting
	}
	// 旧 launcher 残留不能覆盖服务或监护器选择的 direct 模式。
	if choice != "direct" {
		for _, name := range []string{"launcher.pid", "dpid_guard.pid"} {
			if _, err := r.ownedPID(name, "hnc_launcher"); err == nil {
				return Waiting
			}
		}
	}
	return Unavailable
}

func (r Runtime) session() (Session, string) {
	pid, err := r.ownedPID("dpid.pid", "hnc_dpid")
	if os.IsNotExist(err) {
		return Session{}, r.missingService()
	}
	if os.IsPermission(err) {
		return Session{}, "permission_denied"
	}
	if err != nil {
		return Session{}, "unverified_process"
	}
	var sess Session
	if err := r.readJSON(readyFile, &sess); os.IsNotExist(err) {
		return Session{}, Unsupported
	} else if err != nil || sess.PID != pid || !validID(sess.Epoch) {
		return Session{}, "stale_session"
	}
	return sess, ""
}

// Verify 独立读回请求、当前进程、接口和落盘状态。绑定成功并不能证明流量可见。
func (r Runtime) Verify(id, target string, start time.Time) Receipt {
	var ack Receipt
	fail := func(s string) Receipt { return Receipt{Result: s} }
	if !validID(id) || !ValidTarget(target) || r.readJSON(ackFile, &ack) != nil || ack.ID != id || ack.Target != target || ack.Result != Bound {
		return fail("unverified_response")
	}
	now := time.Now()
	if ack.Created < start.UnixMilli() || ack.Created > now.UnixMilli() || now.Sub(time.UnixMilli(ack.Created)) > RequestTimeout+2*time.Second {
		return fail("expired_response")
	}
	if sess, reason := r.session(); reason != "" || sess != ack.Session {
		return fail("daemon_changed")
	}
	if ack.IfIndex <= 0 || target != "auto" && target != ack.Iface || r.Index(ack.Iface) != ack.IfIndex {
		return fail(WrongIface)
	}
	var state struct {
		Mode      string `json:"mode"`
		Interface string `json:"interface"`
		At        int64  `json:"generated_at"`
	}
	b, err := r.read("dpi_state.json", 8<<20)
	if err != nil || json.Unmarshal(b, &state) != nil || state.Mode != "ok" || state.Interface != ack.Iface || state.At < ack.Created/1000 || state.At > now.Unix()+1 {
		return fail("unverified_state")
	}
	// 接口查询与状态文件解析期间守护可能重启，旧回执也可能已被下一请求替换。
	if sess, reason := r.session(); reason != "" || sess != ack.Session {
		return fail("daemon_changed")
	}
	var current Receipt
	if r.readJSON(ackFile, &current) != nil || current != ack {
		return fail("unverified_response")
	}
	return ack
}

// Send 也串行化命令行直调，避免并发覆盖尚未完成的请求。
func (r Runtime) Send(ctx context.Context, id, target string) string {
	if !r.dirOK() || !validID(id) || !ValidTarget(target) {
		return "invalid_request"
	}
	lock, err := os.OpenFile(filepath.Join(r.RunDir, "dpi_rebind.dispatch.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return "lock_failed"
	}
	defer lock.Close()
	if st, err := lock.Stat(); err != nil || !st.Mode().IsRegular() {
		return "lock_failed"
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return Busy
	}
	sess, reason := r.session()
	if reason != "" {
		return reason
	}
	start := time.Now()
	req := Ticket{Session: sess, ID: id, Target: target, Created: start.UnixMilli()}
	if ctx.Err() != nil || r.write(RequestFile, req) != nil {
		return "notify_failed"
	}
	defer os.Remove(filepath.Join(r.RunDir, RequestFile))
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return Timeout
		case <-tick.C:
			var ack Receipt
			if err := r.readJSON(ackFile, &ack); err == nil && ack.Ticket == req {
				if ack.Result == Bound {
					return r.Verify(id, target, start).Result
				}
				switch ack.Result {
				case Idle, Disabled, WrongIface, "open_failed", "state_failed", "config_changed", "invalid_config", "link_down":
					return ack.Result
				default:
					return "unverified_response"
				}
			} else if err != nil && !os.IsNotExist(err) {
				return "invalid_response"
			}
			if current, err := r.ownedPID("dpid.pid", "hnc_dpid"); err != nil || current != sess.PID {
				return "daemon_changed"
			}
		}
	}
}
