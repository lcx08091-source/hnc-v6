package notify

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log"
	"runtime"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
	"hnc.io/dpid/tzlocal"
)

type Sender func(context.Context, string, string, string, string) Result

type Receipt struct {
	Result
	Category string `json:"category"`
	TS       int64  `json:"ts"`
}

// 只允许固定文案进入系统，避免将设备标识、访问内容或泄露原文发往锁屏。
var bodies = map[string]string{
	"unknown":  "发现陌生设备，请在 HNC 中查看。",
	"anomaly":  "检测到设备流量异常，请在 HNC 中查看。",
	"online":   "有设备接入热点。",
	"offline":  "有设备离开热点。",
	"quota":    "有新的流量配额提醒，请在 HNC 中查看。",
	"security": "检测到明文泄露风险，请在 HNC 中查看。",
	"network":  "网络黑匣子记录到延迟突增或带宽高占用，请在 HNC 中查看。",
	"test":     "本机单次测试，看到此条即可划掉。",
}

func (c Config) selectCategory(key string, h int) string {
	a, b := c.QuietStart, c.QuietEnd
	if !c.Enabled || (a < b && h >= a && h < b) || (a > b && (h >= a || h < b)) {
		return ""
	}
	if key == "unknown_online" {
		if c.Unknown {
			return "unknown"
		}
		key = "online"
	}
	switch key {
	case "unknown":
		if c.Unknown {
			return key
		}
	case "anomaly":
		if c.Anomaly {
			return key
		}
	case "online":
		if c.Online {
			return key
		}
	case "offline":
		if c.Offline {
			return key
		}
	case "quota":
		if c.Quota {
			return key
		}
	case "security":
		if c.Security {
			return key
		}
	case "network":
		if c.Network {
			return key
		}
	}
	return ""
}

func Last(dir string) *Receipt {
	path, err := checkedPath(dir, "run", "notification_last.json")
	if err != nil {
		return nil
	}
	b, err := runfs.ReadPublished(path, 2048)
	var r Receipt
	if err != nil || json.Unmarshal(b, &r, json.RejectUnknownMembers(true)) != nil || bodies[r.Category] == "" || r.TS <= 0 {
		return nil
	}
	if r.Via != "root" && r.Via != "shell" {
		return nil
	}
	switch r.Status {
	case "posted", "unconfirmed", "unavailable", "failed":
		return &r
	}
	return nil
}

func record(dir string, r Receipt) error {
	path, err := checkedPath(dir, "run", "notification_last.json")
	if err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return runfs.WriteAtomic(path, b, 0600, false)
}

func deliver(ctx context.Context, dir, mode, key string, send Sender) Receipt {
	tag, title := "hnc_"+key, "HNC"
	if key == "test" {
		n := time.Now().UnixMilli()
		tag = fmt.Sprintf("hnc_test_%d", n)
		title = fmt.Sprintf("HNC 通知测试 · %04d", n%10000)
	}
	result := send(ctx, mode, tag, title, bodies[key])
	if key == "test" {
		result.Detail = title + " · " + result.Detail
	}
	r := Receipt{Result: result, Category: key, TS: time.Now().Unix()}
	if err := record(dir, r); err != nil {
		log.Printf("[notify] 无法保存通知回执: %v", err)
	}
	return r
}

// Test 仅供本机用户主动试发，不改变自动提醒的开关或静默时段。
func Test(ctx context.Context, dir, mode string, send Sender) Receipt {
	if send == nil {
		send = Send
	}
	return deliver(ctx, dir, mode, "test", send)
}

type event struct{ dir, key string }
type dispatcher struct {
	mu               sync.Mutex
	queue            []event
	running          bool
	lastNetworkCheck time.Time
	send             Sender
	// 只有 drain 访问。每个守护进程仅管理一个 HNC 安装目录。
	last map[string]time.Time
}

var system = dispatcher{send: Send}

func Emit(dir, category string) {
	if runtime.GOOS != "android" {
		return
	}
	system.enqueue(event{dir, category})
}

// 同一进程最多一个自动投递者。相同类别合并，无事件不跑定时器。
func (d *dispatcher) enqueue(e event) {
	if e.dir == "" || e.key == "test" || (bodies[e.key] == "" && e.key != "unknown_online") {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// 持续高负载时黑匣子每秒都可能定格。关闭该类提醒时也要限制读盘频率。
	if e.key == "network" {
		if time.Since(d.lastNetworkCheck) < 30*time.Second {
			return
		}
		d.lastNetworkCheck = time.Now()
	}
	for _, p := range d.queue {
		if p == e {
			return
		}
	}
	if len(d.queue) >= len(bodies) {
		return
	}
	d.queue = append(d.queue, e)
	if !d.running {
		d.running = true
		go d.drain()
	}
}

func (d *dispatcher) drain() {
	for {
		d.mu.Lock()
		if len(d.queue) == 0 {
			d.running = false
			d.mu.Unlock()
			return
		}
		e := d.queue[0]
		d.mu.Unlock()

		c, _, err := Load(e.dir)
		if err == nil {
			now := time.Now()
			key := c.selectCategory(e.key, now.In(tzlocal.Location()).Hour())
			cooldown := 30 * time.Second
			if key == "network" {
				cooldown = 15 * time.Minute
			}
			if key != "" && now.Sub(d.last[key]) >= cooldown {
				if d.last == nil {
					d.last = make(map[string]time.Time)
				}
				d.last[key] = now
				deliver(context.Background(), e.dir, c.Mode, key, d.send)
			}
		}
		d.mu.Lock()
		d.queue = d.queue[1:]
		d.mu.Unlock()
	}
}
