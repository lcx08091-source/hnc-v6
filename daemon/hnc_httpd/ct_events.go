// ct_events.go — conntrack DESTROY 事件订阅(按应用流量「精确模式」)
//
// 为什么: app_usage.go 每 10 秒读一次 /proc/net/nf_conntrack 做字节差分, 两类字节
// 会丢: (1) 两次采样之间开始又结束的短连接; (2) 连接结束前最后不到 10 秒的尾巴。
// 内核在连接销毁时会向 NFNLGRP_CONNTRACK_DESTROY 组广播一条 IPCTNL_MSG_CT_DELETE,
// 其中带最终累计计数器(CTA_COUNTERS_ORIG / CTA_COUNTERS_REPLY, 需要
// nf_conntrack_acct=1 —— conntrackSnapshot 首次调用时已尝试打开)。
// 拿到它: 最终字节 − 上次快照字节 = 丢掉的尾巴; 从没在快照里出现过的连接 = 全部字节。
//
// 实现: 纯 Go(标准库 syscall 的 AF_NETLINK/NETLINK_NETFILTER 原始 socket), 不用 cgo,
// CGO_ENABLED=0 GOOS=android GOARCH=arm64 可直接编。订阅失败(无权限 / 内核没编
// CONFIG_NF_CONNTRACK_EVENTS / SELinux 拒绝)时静默退回原来的纯轮询, API 里
// precise=false。事件只做缓冲, 记账统一在 appUsageTick 里做(同一把锁, 同一份
// 设备/应用归属), 避免与轮询差分交叉重复计数 —— 规则见 appUsageAcctStep。
//
// 丢事件: socket 接收队列溢出(ENOBUFS)时内核会丢广播, 此时记一次 lost, 当轮之后
// 日表记录事件缺口。precise 只描述订阅能力，历史是否有缺口看 events_lost。

package main

import (
	"encoding/binary"
	"errors"
	"log"
	"os"
	"sync"
	"syscall"
	"time"
)

// netlink / nfnetlink 常量(字面量, 与 linux uapi 一致; syscall 包未全部导出)
const (
	nlNetfilter              = 12     // NETLINK_NETFILTER
	nfnlGrpConntrackDestroy  = 3      // NFNLGRP_CONNTRACK_DESTROY
	nfnlSubsysCtnetlink      = 1      // NFNL_SUBSYS_CTNETLINK
	ipctnlMsgCtDelete        = 2      // IPCTNL_MSG_CT_DELETE
	nlaFNested               = 0x8000 // NLA_F_NESTED
	nlaFNetByteorder         = 0x4000 // NLA_F_NET_BYTEORDER
	nlaTypeMask              = ^uint16(nlaFNested | nlaFNetByteorder)
	ctaTupleOrig             = 1
	ctaCountersOrig          = 9
	ctaCountersReply         = 10
	ctaTupleIP               = 1
	ctaTupleProto            = 2
	ctaIPv4Src               = 1
	ctaIPv4Dst               = 2
	ctaIPv6Src               = 3
	ctaIPv6Dst               = 4
	ctaProtoNum              = 1
	ctaProtoSrcPort          = 2
	ctaProtoDstPort          = 3
	ctaProtoICMPID           = 4
	ctaProtoICMPType         = 5
	ctaProtoICMPCode         = 6
	ctaProtoICMPv6ID         = 7
	ctaProtoICMPv6Type       = 8
	ctaProtoICMPv6Code       = 9
	ctaCountersBytes         = 2
	ctaCounters32Bytes       = 4 // 老内核的 32 位计数器
	ctEventMaxBuffered       = 1 << 16
	ctEventRcvBuf            = 4 << 20
	ctEventRetryAfterFailure = 60 * time.Second
)

// netlinkSubConn 封装 SOCK_NONBLOCK|SOCK_CLOEXEC + os.NewFile 的 Netlink 订阅句柄,
// 接入 Go runtime epoll netpoll(无 1s SO_RCVTIMEO 轮询唤醒), 并通过 sync.Once 保证单次关闭无 fd 泄漏。
type netlinkSubConn struct {
	f       *os.File
	once    sync.Once
	onClose func()
	feed    ctFeed // 未设置时不受热点计量会话换代影响
}

func newNetlinkSubConnFromFile(f *os.File) *netlinkSubConn {
	return &netlinkSubConn{f: f}
}

func (c *netlinkSubConn) Close() error {
	if c == nil || c.f == nil {
		return nil
	}
	var err error
	c.once.Do(func() {
		_ = c.f.SetReadDeadline(time.Now())
		err = c.f.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func openNetlinkSubConn(proto int, groups uint32, rcvBuf int, name string) (*netlinkSubConn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, proto)
	if err != nil {
		return nil, err
	}
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if rcvBuf > 0 {
		if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, rcvBuf) != nil {
			_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvBuf)
		}
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("os.NewFile returned nil for netlink socket")
	}
	return newNetlinkSubConnFromFile(f), nil
}

func isNetlinkStopOrClosedErr(err error) bool {
	return errors.Is(err, os.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, syscall.EBADF)
}

// netlinkShouldSleep 死定律七: 热点关闭(lvlHotspotOff)且非仿真激活态时主动关闭 Netlink 订阅并进入零唤醒休眠。
func (s *server) netlinkShouldSleep() bool {
	if s != nil && s.simActive() {
		return false
	}
	return activityNow().Level == lvlHotspotOff
}

// watchNetlinkSession 在订阅连接存活期间监听 stop 与活动档位切换;
// 一旦进入待机态或进程停止立即调用 c.Close() 唤醒阻塞在 netpoll 的 Read。
func (s *server) watchNetlinkSession(stop <-chan struct{}, sessDone <-chan struct{}, c *netlinkSubConn) {
	for {
		ch := activityChanged()
		if s.netlinkShouldSleep() {
			_ = c.Close()
			return
		}
		select {
		case <-stop:
			_ = c.Close()
			return
		case <-c.feed:
			_ = c.Close()
			return
		case <-sessDone:
			return
		case <-ch:
		}
	}
}

func waitNetlinkRetryOrWake(stop <-chan struct{}, d time.Duration) bool {
	ch := activityChanged()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stop:
		return false
	case <-ch:
		return true
	case <-t.C:
		return true
	}
}

// ctDestroy 一条连接销毁事件(原方向五元组 + 最终双向字节)
type ctDestroy struct {
	Key    string // 与 ctEntry.key() 同格式
	Src    string
	Dst    string
	UpB    uint64
	DnB    uint64
	HasCnt bool      // 双向最终字节均可信
	At     time.Time // 收到事件的时间(用于判断快照是否已过期)
}

var ctEvents struct {
	mu      sync.Mutex
	buf     []ctDestroy
	active  bool              // 订阅成功且在收
	lost    bool              // 自上次 drain 以来发生过丢事件/缓冲溢出
	losses  map[string]uint64 // 自上次取队以来按原因计数
	lastErr string
	// v5.21: 给 /api/stats_health 的累计计数(进程内单调递增, 不随 drain 清零)
	received uint64
	lostN    uint64
}

// ctProtoName 协议号 → /proc/net/nf_conntrack 里的 l4 名字(key 必须对得上)
func ctProtoName(n uint8) string {
	switch n {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 33:
		return "dccp"
	case 47:
		return "gre"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	case 136:
		return "udplite"
	}
	return "unknown"
}

// nlAttrs 遍历一段 netlink 属性，遇到截断或无效的长度返回 false。
func nlAttrs(b []byte, fn func(t uint16, v []byte)) bool {
	for len(b) >= 4 {
		l := int(binary.LittleEndian.Uint16(b[0:2]))
		t := binary.LittleEndian.Uint16(b[2:4]) & nlaTypeMask
		if l < 4 || l > len(b) {
			return false
		}
		fn(t, b[4:l])
		al := (l + 3) &^ 3
		if al > len(b) {
			return false
		}
		b = b[al:]
	}
	return len(b) == 0
}

// parseCtDestroy 解析一条 nfnetlink conntrack 消息体(nlmsghdr 之后的部分:
// nfgenmsg(4B) + 属性)。只接受 IPCTNL_MSG_CT_DELETE; 其余返回 false。
func parseCtDestroy(msgType uint16, payload []byte, at time.Time) (ctDestroy, bool) {
	if msgType != nfnlSubsysCtnetlink<<8|ipctnlMsgCtDelete {
		return ctDestroy{}, false
	}
	// 无计数也保留完整元组，供 NEW 事件识别建连时间。
	e, ok := parseCtAttributes(payload, nil)
	if !ok {
		return ctDestroy{}, false
	}
	return ctDestroy{Key: e.key(), Src: e.Src, Dst: e.Dst, UpB: e.UpB, DnB: e.DnB, HasCnt: e.Acct, At: at}, true
}

// ctEventsDrain 取走缓冲的事件; 返回 (事件, 订阅是否在线, 本周期是否丢过)
func ctEventsDrain() ([]ctDestroy, bool, bool) {
	events, active, losses := takeCTEvents()
	return events, active, len(losses) > 0
}

func takeCTEvents() ([]ctDestroy, bool, map[string]uint64) {
	ctEvents.mu.Lock()
	defer ctEvents.mu.Unlock()
	evs := ctEvents.buf
	ctEvents.buf = nil
	return evs, ctEvents.active, takeCTLossesLocked()
}

func takeCTLossesLocked() map[string]uint64 {
	losses := ctEvents.losses
	ctEvents.losses = nil
	ctEvents.lost = false
	return losses
}

// ctEventsPrecise 给 API 用: 订阅在线即精确模式
func ctEventsPrecise() bool {
	ctEvents.mu.Lock()
	defer ctEvents.mu.Unlock()
	return ctEvents.active
}

func ctEventLostLocked(reason string) {
	if ctEvents.losses == nil {
		ctEvents.losses = map[string]uint64{}
	}
	ctEvents.losses[reason]++
	ctEvents.lost = true
	ctEvents.lostN++
}

func (feed ctFeed) eventLost(reason string) {
	usageFeed.RLock()
	defer usageFeed.RUnlock()
	if feed == usageFeed.stop {
		ctEvents.mu.Lock()
		ctEventLostLocked(reason)
		ctEvents.mu.Unlock()
	}
}

func ctEventsPush(ev ctDestroy) {
	ctEvents.mu.Lock()
	ctEvents.received++
	if len(ctEvents.buf) >= ctEventMaxBuffered {
		ctEventLostLocked("queue_full")
	} else {
		ctEvents.buf = append(ctEvents.buf, ev)
	}
	ctEvents.mu.Unlock()
}

func ctEventsSetState(active bool, errStr string) {
	ctEvents.mu.Lock()
	ctEvents.active = active
	if active || errStr != "" {
		ctEvents.lastErr = errStr
	}
	// 短暂重订阅不应丢弃此前已到达的事件。换代统一在 rotateCTFeed 清空。
	ctEvents.mu.Unlock()
}

var ctOpenDestroySubFn = func() (*netlinkSubConn, error) {
	return openNetlinkSubConn(nlNetfilter, 1<<(nfnlGrpConntrackDestroy-1), ctEventRcvBuf, "netlink-ct-destroy")
}

// CtEventLoop 后台订阅 conntrack 销毁事件:
//   - 热点关闭待机(lvlHotspotOff 且非仿真态)时主动关闭 socket 并阻塞在 activityChanged(), 0 唤醒;
//   - 连接期通过 SOCK_NONBLOCK + Go runtime epoll netpoll 被动等待内核事件, 无 1s SO_RCVTIMEO 轮询。
func (s *server) CtEventLoop(stop <-chan struct{}) {
	buf := make([]byte, 256*1024)
	lastErr := ""
	for {
		select {
		case <-stop:
			ctEventsSetState(false, "")
			return
		default:
		}
		if s.netlinkShouldSleep() {
			ctEventsSetState(false, "")
			ch := activityChanged()
			if s.netlinkShouldSleep() {
				select {
				case <-stop:
					return
				case <-ch:
					continue
				}
			}
		}

		feed := currentCTFeed()
		conn, err := ctOpenDestroySubFn()
		if err != nil {
			ctEventsSetState(false, err.Error())
			if err.Error() != lastErr {
				lastErr = err.Error()
				log.Printf("app_usage: conntrack destroy events unavailable (%v), polling only (retry every %s, logged once)", err, ctEventRetryAfterFailure)
			}
			if !waitNetlinkRetryOrWake(stop, ctEventRetryAfterFailure) {
				return
			}
			continue
		}

		onClose := conn.onClose
		conn.onClose = func() {
			ctEventsSetState(false, "")
			if onClose != nil {
				onClose()
			}
		}
		conn.feed = feed
		ctEventsSetState(true, "")
		lastErr = ""
		sessDone := make(chan struct{})
		go s.watchNetlinkSession(stop, sessDone, conn)

		recvFailed := false
		for {
			n, rerr := conn.f.Read(buf)
			now := time.Now()
			if rerr != nil {
				select {
				case <-stop:
					close(sessDone)
					_ = conn.Close()
					ctEventsSetState(false, "")
					return
				default:
				}
				if s.netlinkShouldSleep() || isNetlinkStopOrClosedErr(rerr) {
					break
				}
				switch {
				case errors.Is(rerr, syscall.EAGAIN), errors.Is(rerr, syscall.EINTR):
					continue
				case errors.Is(rerr, syscall.ENOBUFS):
					feed.eventLost("enobufs")
					continue
				default:
					log.Printf("app_usage: conntrack event recv: %v, resubscribing", rerr)
					recvFailed = true
				}
				break
			}
			if n <= 0 {
				continue
			}
			msgs, perr := syscall.ParseNetlinkMessage(buf[:n])
			if perr != nil {
				feed.eventLost("invalid_event")
				continue
			}
			for _, m := range msgs {
				if ev, ok := parseCtDestroy(m.Header.Type, m.Data, now); ok {
					feed.pushDestroy(ev)
				} else if m.Header.Type == syscall.NLMSG_OVERRUN {
					feed.eventLost("enobufs")
				} else if m.Header.Type == nfnlSubsysCtnetlink<<8|ipctnlMsgCtDelete {
					feed.eventLost("invalid_event")
				}
			}
		}

		close(sessDone)
		_ = conn.Close()
		if !recvFailed {
			ctEventsSetState(false, "")
			continue
		}
		ctEventsSetState(false, "recv error")
		if !waitNetlinkRetryOrWake(stop, 5*time.Second) {
			return
		}
	}
}
