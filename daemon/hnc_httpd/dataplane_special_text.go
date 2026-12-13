//go:build linux || android

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/safeexec"
	"hnc_httpd/internal/tcstats"
)

// tc 无 -json 支持的设备也能读取。只有本文件拼接的只读命令能进入这个管道。
// 不使用 -force，任一 dump 失败、截断或超时都会令整个结果失效。
func specialTCDump(ctx context.Context, bin, lines string) (string, error) {
	cmd := hardenCmd(exec.CommandContext(ctx, bin, "-batch", "-"))
	cmd.Stdin = strings.NewReader(lines)
	out, overflow, err := safeexec.Capture(ctx, cmd, 512<<10, true)
	if err != nil {
		return "", fmt.Errorf("tc: readback failed: %w", err)
	}
	if overflow || len(out) > 0 && out[len(out)-1] != '\n' {
		return "", errors.New("tc: incomplete text readback")
	}
	return string(out), nil
}

func readV6SpecialText(dir, iface string, idx int, spec v6SpecialClassSpec) (v6SpecialState, error) {
	var st v6SpecialState
	h := getDPTierHooks()
	bin := h.resolveBin("tc")
	if bin == "" {
		return st, errors.New("tc: text reader unavailable")
	}
	same := func() bool { i, e := h.ifaceIndex(iface); return e == nil && i == idx }
	if !same() {
		return st, fmt.Errorf("tc: %s interface changed", iface)
	}
	parent, done := httpCommands.acquire()
	defer done()
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	rows, err := specialTCDump(ctx, bin, fmt.Sprintf("qdisc show dev %s\nclass show dev %s\nfilter show dev %s parent 1:\n", iface, iface, iface))
	if err != nil {
		return st, err
	}
	st, err = parseV6SpecialText(dir, iface, idx, spec, rows)
	if err != nil {
		return st, err
	}
	var inner strings.Builder
	for _, slot := range []v6SpecialSlot{st.target, st.legacy} {
		if slot.class.HandleRaw != 0 {
			fmt.Fprintf(&inner, "filter show dev %s parent %s\n", iface, formatTCHandle(slot.class.HandleRaw))
		}
	}
	if inner.Len() > 0 {
		data, err := specialTCDump(ctx, bin, inner.String())
		if err != nil {
			return st, err
		}
		if strings.TrimSpace(data) != "" {
			return st, fmt.Errorf("tc: %s unexpected child filters", iface)
		}
	}
	if !same() {
		return st, fmt.Errorf("tc: %s interface changed during readback", iface)
	}
	return st, nil
}

func specialTCHandle(raw string) (uint32, bool) {
	major, minor, ok := strings.Cut(raw, ":")
	if !ok || major == "" && minor == "" {
		return 0, false
	}
	if major == "" {
		major = "0"
	}
	if minor == "" {
		minor = "0"
	}
	a, e := strconv.ParseUint(major, 16, 16)
	b, f := strconv.ParseUint(minor, 16, 16)
	return uint32(a<<16 | b), e == nil && f == nil
}

// tc 将 fw 输出成无 handle 的头行、带 handle 的实体行。头行不证明所有权。
// 任何属于目标优先级却无法还原协议、掩码、目标类或副作用的条目均拒绝。
func parseV6SpecialText(dir, iface string, idx int, spec v6SpecialClassSpec, rows string) (v6SpecialState, error) {
	var qs []rtnlQdiscBrief
	cs := map[string]HTBClassStat{}
	var fs []tcIngressFilter
	invalid := func() (v6SpecialState, error) {
		return v6SpecialState{}, fmt.Errorf("tc: unreadable class or filter on %s", iface)
	}
	lastFilter := -1
	header := ""
	for _, line := range strings.Split(rows, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		field := func(key string) string {
			for i, v := range f[:len(f)-1] {
				if v == key {
					return f[i+1]
				}
			}
			return ""
		}
		has := func(key string) bool {
			for _, v := range f {
				if v == key {
					return true
				}
			}
			return false
		}
		switch f[0] {
		case "class", "qdisc":
			if len(f) < 4 || header != "" {
				return invalid()
			}
			lastFilter = -1
			handle, ok := specialTCHandle(f[2])
			if !ok {
				return invalid()
			}
			parent, ok := specialTCHandle(field("parent"))
			if has("root") {
				parent, ok = rtnlTcHRoot, true
			}
			if !ok {
				return invalid()
			}
			if f[0] == "qdisc" {
				q := rtnlQdiscBrief{ifIndex: idx, kind: f[1], handle: handle, parent: parent}
				if q.kind == "htb" && handle == rtnlHtbRootMaj {
					n, e := strconv.ParseUint(strings.TrimPrefix(field("default"), "0x"), 16, 16)
					if e != nil {
						return invalid()
					}
					q.defaultMinor = uint32(n)
				}
				qs = append(qs, q)
				continue
			}
			if handle>>16 != 1 {
				continue
			}
			if f[1] != "htb" {
				return invalid()
			}
			rate, ceil := tcstats.ParseRateBytesPerSecond(field("rate")), tcstats.ParseRateBytesPerSecond(field("ceil"))
			if rate <= 0 || ceil < rate {
				return invalid()
			}
			c := HTBClassStat{ClassID: formatTCHandle(handle), HandleRaw: handle, ParentRaw: parent, Parent: formatTCHandle(parent), RateBps: uint64(rate), CeilBps: uint64(ceil), RateKbit: uint64(rate) / 125, CeilKbit: uint64(ceil) / 125}
			if v := field("prio"); v != "" {
				n, e := strconv.ParseUint(v, 10, 8)
				if e != nil {
					return invalid()
				}
				c.Prio = uint32(n)
			} else if handle == spec.classID {
				return invalid()
			}
			if _, dup := cs[c.ClassID]; dup {
				return invalid()
			}
			cs[c.ClassID] = c
		case "filter":
			lastFilter = -1
			pref := field("pref")
			if pref == "" {
				pref = field("prio")
			}
			p, e := strconv.ParseUint(pref, 10, 16)
			if e != nil || p == 0 {
				return invalid()
			}
			var kind string
			for i := 1; i+2 < len(f); i++ {
				if f[i] == "pref" || f[i] == "prio" {
					kind = f[i+2]
					break
				}
			}
			if kind == "" {
				return invalid()
			}
			t := tcIngressFilter{priority: uint16(p), kind: kind}
			protocol := field("protocol")
			switch protocol {
			case "all":
				t.protocol = rtnlEthPAll
			case "ip":
				t.protocol = rtnlEthPIP
			case "ipv6":
				t.protocol = rtnlEthPIPv6
			}
			id := field("classid")
			if id == "" {
				id = field("flowid")
			}
			if id != "" {
				var ok bool
				t.classID, ok = specialTCHandle(id)
				if !ok {
					return invalid()
				}
			}
			if kind == "fw" {
				key := pref + "/" + protocol
				if header != "" && header != key {
					return invalid()
				}
				raw := field("handle")
				if raw == "" && id == "" {
					if header != "" {
						return invalid()
					}
					header = key
					continue
				}
				header = ""
				val, mask, masked := strings.Cut(raw, "/")
				n, e := strconv.ParseUint(val, 0, 32)
				if e != nil {
					return invalid()
				}
				t.handle = uint32(n)
				if masked {
					n, e = strconv.ParseUint(mask, 0, 32)
					if e != nil {
						return invalid()
					}
					t.markMask = uint32(n)
				}
				t.hasActions = has("police") || has("action") || has("indev") || has("skip_sw") || field("chain") != "" && field("chain") != "0"
			} else if header != "" {
				return invalid()
			}
			fs = append(fs, t)
			lastFilter = len(fs) - 1
		default:
			if lastFilter < 0 {
				return invalid()
			}
			fs[lastFilter].hasActions = true
		}
	}
	if header != "" {
		return invalid()
	}
	return inspectV6SpecialTree(dir, iface, idx, spec, qs, cs, fs)
}
