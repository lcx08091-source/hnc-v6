// Package tcpath 定义控制面和看门狗共用的 IFB 入口核验条件。
package tcpath

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
)

// IPv6Required 只在内核明确关闭此接口的 IPv6 时允许单栈入口。
// 网卡刚启动时可能还没拿到 IPv6 地址，这不等于协议栈已关闭。
func IPv6Required(index int) bool {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return true
	}
	v, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + iface.Name + "/disable_ipv6")
	return err != nil || strings.TrimSpace(string(v)) != "1"
}

type Coverage struct{ v4, v6 redirect }

type redirect struct {
	pref  uint16
	toIFB bool
}

// 每个协议族只看最先导流的规则。同优先级有其他目标时无法证明全覆盖。
func (r *redirect) add(pref uint16, toIFB bool) {
	if r.pref == 0 || pref < r.pref || pref == r.pref && !toIFB {
		*r = redirect{pref, toIFB}
	}
}

func (c *Coverage) Add(pref, proto uint16, toIFB bool) {
	if pref == 0 {
		return
	}
	switch {
	case proto == 3 && (!toIFB || pref == 2):
		c.v4.add(pref, toIFB)
		c.v6.add(pref, toIFB)
	case proto == 0x800 && (!toIFB || pref == 2):
		c.v4.add(pref, toIFB)
	case proto == 0x86dd && (!toIFB || pref == 3):
		c.v6.add(pref, toIFB)
	}
}

func (c Coverage) Complete(needV6 bool) bool { return c.v4.toIFB && (!needV6 || c.v6.toIFB) }

// U32Any 仅接受 HNC 写入的终止键。动态偏移、额外键和非零掩码都不能证明全覆盖。
func U32Any(sel []byte) bool {
	return len(sel) == 32 && sel[0] == 1 && sel[2] == 1 && binary.LittleEndian.Uint32(sel[16:]) == 0 &&
		binary.LittleEndian.Uint32(sel[20:]) == 0 && binary.LittleEndian.Uint64(sel[24:]) == 0
}

// FromText 根据每个独立的 filter 条目核对 tc 回退输出，不跨条目拼接动作和选择器。
func FromText(out string) Coverage {
	var got Coverage
	for _, entry := range strings.Split("\n"+strings.ToLower(out), "\nfilter ")[1:] {
		fields := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(entry))
		var proto, pref uint16
		var any, u32, redirect, invalid, foreign, otherChain bool
		keys, actions := 0, 0
		for i, f := range fields {
			next := ""
			if i+1 < len(fields) {
				next = fields[i+1]
			}
			switch f {
			case "pref", "prio":
				n, _ := strconv.ParseUint(next, 10, 16)
				pref = uint16(n)
			case "protocol":
				proto = map[string]uint16{"ip": 0x800, "ipv6": 0x86dd, "all": 3}[next]
			case "chain":
				if next != "0" {
					otherChain = true
				}
			case "matchall":
				any = true
			case "u32":
				u32 = true
			case "match":
				keys++
				mask, value, ok := strings.Cut(next, "/")
				if !ok || len(mask) == 0 || len(value) == 0 || strings.Trim(mask+value, "0") != "" {
					invalid = true
				}
			case "at":
				if keys > 0 && next != "0" {
					invalid = true
				}
			case "action":
				actions++
				if actions > 1 || (next != "order" && next != "mirred") {
					invalid = true
				}
			case "flowid":
				// iproute2 对无目标类的终止 u32 也会输出空 flowid，后随硬件状态。
				if next != "not_in_hw" && next != "in_hw" && next != "???" && next != "match" {
					invalid = true
				}
			case "link", "indev", "mark", "skip_sw", "conditional", "police", "gact", "goto", "drop", "shot", "classid", "pipe", "pass", "continue":
				invalid = true
			case "mirred":
				rest := fields[i+1:]
				if redirect || len(rest) < 4 || next != "egress" || rest[1] != "redirect" {
					invalid = true
					continue
				}
				rest = rest[2:]
				if rest[0] == "to" {
					rest = rest[1:]
				}
				if len(rest) < 2 || (rest[0] != "device" && rest[0] != "dev" && rest[0] != "ifindex") {
					invalid = true
					continue
				}
				redirect = rest[0] != "ifindex" && rest[1] == "ifb0"
				foreign = foreign || !redirect
			}
		}
		if otherChain {
			continue
		}
		if foreign {
			got.Add(pref, proto, false)
		} else if !invalid && redirect && (any && !u32 && keys == 0 || u32 && !any && keys == 1) {
			got.Add(pref, proto, true)
		}
	}
	return got
}
