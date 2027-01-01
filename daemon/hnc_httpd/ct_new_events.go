// ct_new_events.go — v5.21 conntrack NEW 事件(用户态接收时间)
//
// 用途: traffic_ident.go 的「共现推断」要知道同一台设备的两条连接是不是在 ±5 秒内
// 先后建立的。/proc 轮询只有 10 秒粒度(只知道「这一轮新出现」), 订阅
// NFNLGRP_CONNTRACK_NEW 后按接收时间近似；订阅延迟时，快照可能更早看到该连接。
//
// 与 ct_events.go(DESTROY)分开用独立 socket: NEW 事件量更大, 接收队列溢出只影响
// 这里(退回 10 秒粒度), 不会让按应用流量的「精确模式」掉成 precise=false。
// 失败(无 CONFIG_NF_CONNTRACK_EVENTS / SELinux)静默, 60 秒重试一次, 只记一次日志。
// 缓冲是 key → 首次时间的 map, 上限 ctNewMaxBuffered, 每 10 秒被 appUsageTick 取走。

package main

import (
	"errors"
	"log"
	"sync"
	"syscall"
	"time"
)

const (
	nfnlGrpConntrackNew = 1 // NFNLGRP_CONNTRACK_NEW
	ipctnlMsgCtNew      = 0 // IPCTNL_MSG_CT_NEW
	ctNewMaxBuffered    = 1 << 15
	ctNewRcvBuf         = 2 << 20
)

type ctNewExtra struct {
	count int
	last  time.Time
}

var ctNewEvents struct {
	mu     sync.Mutex
	buf    map[string]time.Time  // 共现仍用首次接收时刻
	extra  map[string]ctNewExtra // 同一轮同一元组的后续 NEW 次数，只为发生复用的键分配
	active bool
}

// parseCtNew 解析一条 IPCTNL_MSG_CT_NEW(属性布局与 DELETE 相同, 复用 parseCtDestroy)
func parseCtNew(msgType uint16, payload []byte, at time.Time) (ctDestroy, bool) {
	if msgType != nfnlSubsysCtnetlink<<8|ipctnlMsgCtNew {
		return ctDestroy{}, false
	}
	return parseCtDestroy(nfnlSubsysCtnetlink<<8|ipctnlMsgCtDelete, payload, at)
}

func ctNewPush(key string, at time.Time) {
	ctNewEvents.mu.Lock()
	if ctNewEvents.buf == nil {
		ctNewEvents.buf = map[string]time.Time{}
	}
	if _, ok := ctNewEvents.buf[key]; ok {
		if ctNewEvents.extra == nil {
			ctNewEvents.extra = make(map[string]ctNewExtra)
		}
		// 一批最多能观测到 ctEventMaxBuffered 条终值和一个仍在表内的连接。
		e := ctNewEvents.extra[key]
		e.count = min(e.count+1, ctEventMaxBuffered)
		e.last = at
		ctNewEvents.extra[key] = e
	} else if len(ctNewEvents.buf) < ctNewMaxBuffered {
		ctNewEvents.buf[key] = at
	}
	ctNewEvents.mu.Unlock()
}

// ctNewDrain 取走缓冲: key → 建立时间; 第二个返回值 = 订阅是否在线
func ctNewDrain() (map[string]time.Time, bool) {
	first, _, active := ctNewDrainUsage()
	return first, active
}

func ctNewDrainUsage() (map[string]time.Time, map[string]ctNewExtra, bool) {
	ctNewEvents.mu.Lock()
	defer ctNewEvents.mu.Unlock()
	first, extra := ctNewEvents.buf, ctNewEvents.extra
	ctNewEvents.buf, ctNewEvents.extra = nil, nil
	return first, extra, ctNewEvents.active
}

func ctNewSetActive(v bool) {
	ctNewEvents.mu.Lock()
	ctNewEvents.active = v
	if !v {
		ctNewEvents.buf, ctNewEvents.extra = nil, nil
	}
	ctNewEvents.mu.Unlock()
}

var ctOpenNewSubFn = func() (*netlinkSubConn, error) {
	return openNetlinkSubConn(nlNetfilter, 1<<(nfnlGrpConntrackNew-1), ctNewRcvBuf, "netlink-ct-new")
}

// CtNewEventLoop 后台订阅 conntrack NEW 事件:
//   - 热点关闭待机(lvlHotspotOff 且非仿真态)时主动关闭 socket 并阻塞在 activityChanged(), 0 唤醒;
//   - 连接期走 SOCK_NONBLOCK + Go runtime epoll netpoll, 移除 1s SO_RCVTIMEO 轮询。
func (s *server) CtNewEventLoop(stop <-chan struct{}) {
	buf := make([]byte, 256*1024)
	lastErr := ""
	for {
		select {
		case <-stop:
			ctNewSetActive(false)
			return
		default:
		}
		if s.netlinkShouldSleep() {
			ctNewSetActive(false)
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
		conn, err := ctOpenNewSubFn()
		if err != nil {
			ctNewSetActive(false)
			if err.Error() != lastErr {
				lastErr = err.Error()
				log.Printf("ident: conntrack NEW events unavailable (%v), co-occurrence uses 10s poll granularity", err)
			}
			if !waitNetlinkRetryOrWake(stop, ctEventRetryAfterFailure) {
				return
			}
			continue
		}

		conn.feed = feed
		ctNewSetActive(true)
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
					ctNewSetActive(false)
					return
				default:
				}
				if s.netlinkShouldSleep() || isNetlinkStopOrClosedErr(rerr) {
					break
				}
				switch {
				case errors.Is(rerr, syscall.EAGAIN), errors.Is(rerr, syscall.EINTR), errors.Is(rerr, syscall.ENOBUFS):
					continue // 溢出只丢这批事件: 那些连接退回 10 秒粒度
				default:
					recvFailed = true
				}
				break
			}
			if n <= 0 {
				continue
			}
			msgs, perr := syscall.ParseNetlinkMessage(buf[:n])
			if perr != nil {
				continue
			}
			for _, m := range msgs {
				if ev, ok := parseCtNew(m.Header.Type, m.Data, now); ok {
					feed.pushNew(ev.Key, now)
				}
			}
		}

		close(sessDone)
		_ = conn.Close()
		ctNewSetActive(false)
		if !recvFailed {
			continue
		}
		if !waitNetlinkRetryOrWake(stop, 5*time.Second) {
			return
		}
	}
}
