package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
)

// 独占锁上标明这批文件能否一起使用。换代失败时，旧快照可能属于前一进程、
// 已被替换或不可写，不能依赖删除文件。所有写入与关闭均受 mu 串行保护。
type hotspotLease struct {
	mu               sync.Mutex
	fd               int
	run, session     string
	pending, stopped bool
}

// 锁不能经由 rename 替换。只在原持锁描述符写入固定长度记录，拒绝别名及外来内容。
func (g *hotspotLease) write(record string) error {
	if id, _ := runfs.ParseHotspotRecord(record); id == "" {
		return errors.New("invalid hotspot session")
	}
	var st, path syscall.Stat_t
	if err := syscall.Fstat(g.fd, &st); err != nil {
		return err
	}
	if err := syscall.Lstat(filepath.Join(g.run, lockFileName), &path); err != nil {
		return err
	}
	if st.Nlink != 1 || path.Nlink != 1 || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Dev != path.Dev || st.Ino != path.Ino {
		return errors.New("dpid lock ownership changed")
	}
	b := make([]byte, len(record))
	if st.Size != 0 {
		if st.Size != int64(len(record)) {
			return errors.New("unknown dpid lock content")
		}
		if n, err := syscall.Pread(g.fd, b, 0); err != nil || n != len(b) {
			return errors.Join(io.ErrUnexpectedEOF, err)
		}
		if id, _ := runfs.ParseHotspotRecord(string(b)); id == "" {
			return errors.New("foreign dpid lock content")
		}
		if string(b) == record {
			return nil
		}
	}
	n, err := syscall.Pwrite(g.fd, []byte(record), 0)
	if n != len(record) || err != nil {
		// 禁止在空间不足时沿用上一条 ready。空锁也表示没有可用证据。
		return errors.Join(io.ErrShortWrite, err, syscall.Ftruncate(g.fd, 0))
	}
	if n, err := syscall.Pread(g.fd, b, 0); err != nil || n != len(b) || string(b) != record {
		return errors.Join(errors.New("unconfirmed dpid lock write"), err)
	}
	return nil
}

func (g *hotspotLease) begin() {
	g.pending = true
	// 开机尚未校时也必须能撤销旧值；非法系统时间只允许进入 reset。
	n := max(time.Now().UnixNano(), int64(1_000_000_000_000_000_000))
	if err := g.write("HNC1 reset " + strconv.FormatInt(n, 10) + "\n"); err != nil {
		log.Printf("WARN: block previous hotspot session: %v", err)
	}
}

func (g *hotspotLease) commit() error {
	if err := g.write("HNC1 ready " + g.session + "\n"); err != nil {
		return err
	}
	if runfs.HotspotSession(g.run) != g.session {
		return fmt.Errorf("unconfirmed hotspot session %s", g.session)
	}
	g.pending = false
	return nil
}

func (g *hotspotLease) notify() {
	// 复用看门狗已有的幂等标记。不要覆盖并发的规则变更通知。
	// 没有动态规则、目标或上次下发痕迹时，无需唤醒整个应用限速脚本。
	if st, err := os.Lstat(filepath.Join(filepath.Dir(g.run), "data", "app_limits.flat")); os.IsNotExist(err) || err == nil && st.Size() == 0 {
		needed := false
		for _, name := range []string{
			"app_limits.targets", "app_limits.devs", "app_limits.tree",
			"app_limits.full_state.sig", "app_limits.applied.sig", "app_limits.ip6",
			"app_qos.plan", "app_qos.state", "app_qos.pending", "app_qos.sig", "app_qos.ip6",
		} {
			if _, err := os.Lstat(filepath.Join(g.run, name)); !os.IsNotExist(err) {
				needed = true
				break
			}
		}
		if !needed {
			return
		}
	}
	f, err := os.OpenFile(filepath.Join(g.run, "app_limit.dirty"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err == nil {
		err = f.Close()
	}
	if err != nil && !os.IsExist(err) {
		log.Printf("WARN: notify app limit refresh: %v", err)
	}
}

// 只在换代未完成时利用既有的流日志刷新节拍补写，不新增轮询。
func (g *hotspotLease) flush(sw *output.Writer, flows *output.FlowLog, _ time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped {
		return nil
	}
	// 定时器可能在深睡、调度延迟或等锁前已经触发。过时的时刻会把新握手当成未来记录丢弃。
	now := time.Now()
	err := flows.Flush(now)
	if !g.pending {
		return err
	}
	if err = errors.Join(err, sw.RetryHotspotEvidence(now)); err != nil {
		return err
	}
	if err = sw.CommitHotspotEvidence(flows, g.commit); err != nil {
		return err
	}
	g.notify()
	return nil
}

// 无效墙钟恢复或明显回拨后，在采集循环的安全点重新绑定一次。
func (g *hotspotLease) clockNeedsReset(now time.Time) bool {
	if g == nil || now.Unix() < 1_000_000_000 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ns, err := strconv.ParseInt(g.session, 10, 64)
	return !g.stopped && g.session != "" && (err != nil || ns < 1_000_000_000_000_000_000 || ns > now.Add(5*time.Second).UnixNano())
}

func (g *hotspotLease) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.stopped {
		g.stopped = true
		g.begin()
		g.notify()
	}
}
