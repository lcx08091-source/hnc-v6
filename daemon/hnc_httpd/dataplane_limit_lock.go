package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dpLockPollInterval = 25 * time.Millisecond
	dpTCLockMaxRounds  = 120
	dpTCLockStaleSec   = 25
)

var nativeDPLockMu sync.Mutex

// 用打开的目录固定本代锁。路径被改名并重新创建后，旧持有者不能删除新目录内的文件，
// 即使操作名、PID 和秒级时间戳完全相同。只清理协议定义的文件，不递归删除目录。
type pinnedDPLock struct {
	*os.Root
	id os.FileInfo
}

func pinDPLock(path string) (pinnedDPLock, error) {
	id, err := os.Lstat(path)
	if err != nil {
		return pinnedDPLock{}, err
	}
	if !id.IsDir() {
		return pinnedDPLock{}, errors.New("dataplane lock is not a directory")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return pinnedDPLock{}, err
	}
	current, err := r.Stat(".")
	if err != nil || !os.SameFile(id, current) {
		r.Close()
		return pinnedDPLock{}, errors.New("dataplane lock generation changed")
	}
	return pinnedDPLock{r, id}, nil
}

func (l pinnedDPLock) current() bool {
	info, err := os.Lstat(l.Name())
	return err == nil && os.SameFile(l.id, info)
}

// 缺少登记文件（mkdir 后中断）和已有的零长度文件必须分开处理。
// 记录文件身份，避免内容相同的替换被误认成初读到的那份登记。
type dpLockRecord struct {
	info os.FileInfo
	line string
}

func (l pinnedDPLock) record(name string) (dpLockRecord, error) {
	var out dpLockRecord
	info, err := l.Lstat(name)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if !info.Mode().IsRegular() || info.Size() > 512 {
		return out, errors.New("invalid dataplane owner file")
	}
	f, err := l.Open(name)
	if err != nil {
		return out, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return out, errors.New("dataplane owner changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil || int64(len(b)) != info.Size() {
		return out, errors.New("dataplane owner read incomplete")
	}
	return dpLockRecord{info, string(b)}, nil
}

func (l pinnedDPLock) matches(name string, expected dpLockRecord) bool {
	got, err := l.record(name)
	return err == nil && got.info != nil && expected.info != nil && os.SameFile(got.info, expected.info) && got.line == expected.line
}

// 正常申请者与接管空锁的回收者用相同的排他创建协议。不覆盖已登记的同名持有者。
func (l pinnedDPLock) publish(name, line string) (dpLockRecord, error) {
	var out dpLockRecord
	if !l.current() {
		return out, errors.New("dataplane lock generation changed")
	}
	f, err := l.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return out, err
	}
	info, err := f.Stat()
	if err != nil {
		return out, errors.Join(err, f.Close())
	}
	_, writeErr := f.WriteString(line)
	return l.finishPublication(name, dpLockRecord{info, line}, errors.Join(writeErr, f.Close()))
}

// 文件可能已写入完整 PID，直到关闭或复读才失败。只撤销本次同一文件的完整登记，
// 避免留下长期存活的 daemon PID。空占位仍由正常宽限处理。
func (l pinnedDPLock) finishPublication(name string, r dpLockRecord, err error) (dpLockRecord, error) {
	if err == nil {
		if l.matches(name, r) && l.current() {
			return r, nil
		}
		err = errors.New("dataplane lock owner changed")
	}
	if r.line != "" && !l.releaseRecord(name, r) {
		err = errors.Join(err, errors.New("dataplane lock registration cleanup unconfirmed"))
	}
	return dpLockRecord{}, err
}

func (l pinnedDPLock) releaseRecord(name string, r dpLockRecord) bool {
	if !l.current() || !l.matches(name, r) || l.Remove(name) != nil {
		return false
	}
	return l.current() && os.Remove(l.Name()) == nil
}

// 占位仍为零字节，进程中断后沿用原有宽限。绝不把长期运行的守护进程 PID
// 写入主锁占位，否则清理失败时，即使没有持有者后续请求也无法接管。
func (l pinnedDPLock) seal(name string, before dpLockRecord) (dpLockRecord, bool) {
	if before.info == nil {
		r, err := l.publish(name, "")
		return r, err == nil
	}
	return before, l.current() && l.matches(name, before)
}

// 遇到协议以外的内容时保留现场。不递归遍历或删除目录。
func (l pinnedDPLock) knownEntries(member string, allowClaim bool) bool {
	d, err := l.Open(".")
	if err != nil {
		return false
	}
	defer d.Close()
	names, err := d.ReadDir(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	for _, item := range names {
		if item.Name() == member && item.Type().IsRegular() {
			continue
		}
		if allowClaim && item.Name() == "reclaim" && item.IsDir() {
			continue
		}
		return false
	}
	return true
}

func dpHolderAlive(owner string) bool {
	fields := strings.Fields(owner)
	if len(fields) == 0 {
		return false
	}
	pid, err := strconv.Atoi(fields[0])
	return err == nil && pid > 0 && dpPidAlive(pid)
}

func tryReclaimStaleGateDir(path string) {
	l, err := pinDPLock(path)
	if err != nil {
		return
	}
	defer l.Close()
	before, err := l.record("pid")
	if err != nil || dpHolderAlive(before.line) || (strings.TrimSpace(before.line) == "" && time.Since(l.id.ModTime()) < 5*time.Second) {
		return
	}
	guard := path + ".reclaim" // 与 hnc_lock.sh 使用同一互斥目录，旧版可能只留下空目录。
	if err := os.Mkdir(guard, 0700); err != nil {
		if !os.IsExist(err) || !reapOldClaim(guard, "pid") || os.Mkdir(guard, 0700) != nil {
			return
		}
	}
	reaper, err := pinDPLock(guard)
	if err != nil {
		return
	}
	defer reaper.Close()
	ticket, err := reaper.publish("pid", strconv.Itoa(os.Getpid())+"\n")
	if err != nil {
		return
	}
	defer reaper.releaseRecord("pid", ticket)
	sealed, ok := l.seal("pid", before)
	if !ok || dpHolderAlive(sealed.line) {
		return
	}
	if depth, err := l.Lstat("depth"); err == nil {
		if !depth.Mode().IsRegular() || l.Remove("depth") != nil {
			return
		}
	} else if !os.IsNotExist(err) {
		return
	}
	l.releaseRecord("pid", sealed)
}

func reapOldClaim(path, member string) bool {
	claim, err := pinDPLock(path)
	if err != nil {
		return false
	}
	defer claim.Close()
	before, err := claim.record(member)
	if err != nil || !claim.knownEntries(member, false) || dpHolderAlive(before.line) {
		return false
	}
	// TC 回收记录固定 25 秒宽限，gate 的 pid 沿用 5 秒写入窗口。
	if member == "pid" {
		if !staleDPLock(member, before.line, claim.id.ModTime()) {
			return false
		}
	} else if time.Since(claim.id.ModTime()) < dpTCLockStaleSec*time.Second {
		return false
	}
	sealed, ok := claim.seal(member, before)
	return ok && claim.releaseRecord(member, sealed)
}

func tryReclaimTCActionLock(path string) bool {
	return reclaimDPLock(path, "owner")
}

func staleDPLock(member, owner string, created time.Time) bool {
	if dpHolderAlive(owner) {
		return false
	}
	if member == "pid" {
		// v6_sync.lock 的死 PID 立即接管。未登记或不完整时保留五秒写入窗口。
		p, err := strconv.Atoi(strings.TrimSpace(owner))
		return (err == nil && p > 0) || time.Since(created) >= 5*time.Second
	}
	since := created.Unix()
	if fields := strings.Fields(owner); len(fields) >= 3 {
		if ts, e := strconv.ParseInt(fields[2], 10, 64); e == nil && ts > 0 {
			since = ts
		}
	}
	return time.Now().Unix()-since >= dpTCLockStaleSec
}

// tc_action.lock 与 v6_sync.lock 共用回收事务。登记文件和写入宽限分别兼容各自脚本。
func reclaimDPLock(path, member string) bool {
	l, err := pinDPLock(path)
	if err != nil {
		return false
	}
	defer l.Close()
	before, err := l.record(member)
	if err != nil || !staleDPLock(member, before.line, l.id.ModTime()) || !l.current() || !l.knownEntries(member, true) {
		return false
	}
	claimPath := filepath.Join(path, "reclaim")
	if err := l.Mkdir("reclaim", 0700); err != nil {
		// 删除过期 claim 会改动父目录 mtime。同代内直接继续一次，
		// 避免重新给早已过期的空锁计算 5/25 秒宽限。
		if !os.IsExist(err) || !l.current() || !reapOldClaim(claimPath, "owner") ||
			!l.current() || l.Mkdir("reclaim", 0700) != nil {
			return false
		}
	}
	if !l.current() {
		_ = l.Remove("reclaim")
		return false
	}
	claim, err := pinDPLock(claimPath)
	if err != nil {
		return false
	}
	defer claim.Close()
	if !l.current() {
		return false
	}
	token, err := claim.publish("owner", strconv.Itoa(os.Getpid())+"\n")
	if err != nil {
		return false
	}
	// 独占 claim 后先封住迟到登记，再核对锁目录、登记及回收者。
	// 失败只释放本次登记，绝不删除替换后的同名文件。
	frozenRecord, ok := l.seal(member, before)
	stale := fmt.Sprintf("%s.stale.%d.%d", path, os.Getpid(), time.Now().UnixNano())
	_, targetErr := os.Lstat(stale)
	if !ok || !os.IsNotExist(targetErr) || !l.knownEntries(member, true) ||
		!l.matches(member, frozenRecord) || dpHolderAlive(frozenRecord.line) ||
		!claim.matches("owner", token) || !claim.current() || !l.current() || os.Rename(path, stale) != nil {
		claim.releaseRecord("owner", token)
		return false
	}
	frozen, err := os.Lstat(stale)
	if err != nil || !os.SameFile(l.id, frozen) || !l.matches(member, frozenRecord) ||
		!claim.matches("owner", token) {
		return false
	}
	if claim.Remove("owner") != nil || l.Remove("reclaim") != nil || l.Remove(member) != nil {
		return false
	}
	return finishReclaimedTC(l, stale)
}

// 另一进程可能刚用旧目录句柄执行 mkdirat("reclaim")，随后发现已换代而退出。
// 只处理本次刚隔离的旧目录及空的并发 claim，绝不清理其他代次或未知内容。
func finishReclaimedTC(l pinnedDPLock, stale string) bool {
	for round := 0; round < dpTCLockMaxRounds; round++ {
		frozen, err := os.Lstat(stale)
		if err != nil || !os.SameFile(l.id, frozen) {
			return false
		}
		if err := os.Remove(stale); err == nil {
			return true
		} else if !os.IsExist(err) {
			return false
		}
		d, err := l.Open(".")
		if err != nil {
			return false
		}
		names, readErr := d.ReadDir(-1)
		d.Close()
		if readErr != nil {
			return false
		}
		if len(names) == 0 {
			continue
		}
		if len(names) != 1 || names[0].Name() != "reclaim" || !names[0].IsDir() {
			return false
		}
		if err := l.Remove("reclaim"); err != nil && !os.IsNotExist(err) {
			return false
		}
	}
	return false
}

// 原生变更与 tc_manager/app_qos/app_limits 共享 pid op epoch 协议。
// 活进程不因执行耗时超过旧租期而丢锁；锁等待与同进程排队合计最多约 3 秒。
func acquireNativeDataplaneLock(dir, op string) (func(), error) {
	lease, err := acquireNativeDataplaneLease(dir, op)
	if err != nil {
		return nil, err
	}
	return lease.release, nil
}

// 多阶段写入核对目录代次和持有者。某个环节失去锁后，旧事务不能再改下一跳或回滚新写者。
type nativeDPLease struct {
	current func() bool
	release func()
}

func acquireNativeDataplaneLease(dir, op string) (*nativeDPLease, error) {
	if strings.TrimSpace(dir) == "" {
		return &nativeDPLease{current: func() bool { return true }, release: func() {}}, nil
	}
	if strings.TrimSpace(op) == "" {
		op = "native_dp"
	}
	if len(op) > 128 || len(strings.Fields(op)) != 1 || strings.ContainsAny(op, "\t\r\n") {
		return nil, errors.New("invalid tc operation")
	}
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0755); err != nil {
		return nil, err
	}
	gate := filepath.Join(run, "lock", "gate")
	lock := filepath.Join(run, "tc_action.lock")
	busy := errors.New("native dataplane: lock busy timeout")
	round := 0
	for !nativeDPLockMu.TryLock() {
		if round >= dpTCLockMaxRounds {
			return nil, busy
		}
		time.Sleep(dpLockPollInterval)
		round++
	}
	acquired := false
	defer func() {
		if !acquired {
			nativeDPLockMu.Unlock()
		}
	}()
	for ; round < dpTCLockMaxRounds; round++ {
		if _, err := os.Lstat(gate); !os.IsNotExist(err) {
			if err != nil {
				return nil, err
			}
			if round >= 40 && (round-40)%10 == 0 {
				tryReclaimStaleGateDir(gate)
			}
			time.Sleep(dpLockPollInterval)
			continue
		}
		if err := os.Mkdir(lock, 0755); err != nil {
			if !os.IsExist(err) {
				return nil, err
			}
			if !tryReclaimTCActionLock(lock) {
				time.Sleep(dpLockPollInterval)
			}
			continue
		}
		l, err := pinDPLock(lock)
		if err != nil {
			return nil, err
		}
		line := fmt.Sprintf("%d %s %d\n", os.Getpid(), op, time.Now().Unix())
		ticket, err := l.publish("owner", line)
		if err != nil {
			l.Close()
			return nil, err
		}
		// mkdir 与写入 owner 之间 gate 可能已经切换，再检查一次。
		if _, err := os.Lstat(gate); !os.IsNotExist(err) || !l.current() {
			l.releaseRecord("owner", ticket)
			l.Close()
			if err != nil && !os.IsNotExist(err) {
				return nil, err
			}
			time.Sleep(dpLockPollInterval)
			continue
		}
		acquired = true
		return &nativeDPLease{
			current: func() bool {
				return l.matches("owner", ticket) && l.current()
			},
			release: sync.OnceFunc(func() {
				l.releaseRecord("owner", ticket)
				l.Close()
				nativeDPLockMu.Unlock()
			}),
		}, nil
	}
	return nil, busy
}
