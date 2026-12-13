package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// 两个优先级策略共用正交位，Leash 要先标记，Express 保留已有 Leash 选择。
// 校验目标掩码及实际引用；同名前缀、跳入其它策略或未识别的行不能作为归属证据。
func tacticalOwnedRow(chain string, row []string) bool {
	norm, valid := fwNormRow(row)
	if !valid {
		return false
	}
	mark := uint32(v6ExpressDefaultMark)
	if chain == leashMangleChainName {
		mark = v6LeashDefaultMark
	}
	mask := uint32(DefaultAppQoSMarkMask) & 0xffff0000
	value := fmt.Sprintf("%x/%x", mark&mask, mask)
	atoms := " " + norm + " "
	has := func(s string) bool { return strings.Contains(atoms, " "+s+" ") }
	switch fwJumpTarget(row) {
	case "CONNMARK":
		m := strconv.FormatUint(uint64(mask), 16)
		return len(strings.Fields(norm)) == 6 && has("--nfmask="+m) && has("--ctmask="+m) && has("--mark="+value) &&
			(has("-m=connmark") && has("--restore-mark") || has("-m=mark") && has("--save-mark"))
	case "MARK":
		// FORWARD 仅清理本策略的旧选择，保留带设备标志的 QoS 以及其他位域。
		if has("--set-xmark=0/" + strconv.FormatUint(uint64(mask), 16)) {
			return len(strings.Fields(norm)) == 4 && has("-m=mark") && has(fmt.Sprintf("--mark=%x/%x", mark&mask, v6SpecialFilterMask))
		}
		if !has("--set-xmark=" + value) {
			return false
		}
		mac, src, dst := false, false, false
		for _, f := range strings.Fields(norm) {
			switch {
			case strings.HasPrefix(f, "--mac-source="):
				mac = true
			case strings.HasPrefix(f, "-s="):
				src = true
			case strings.HasPrefix(f, "-d="):
				dst = true
			}
		}
		extra := 0
		if mac {
			extra = 1
		}
		if chain == leashMangleChainName {
			// 兼容旧版仅 MAC + 目的地址。新版上行必须同时证明源地址、MAC 和目标地址。
			if !dst || !src && !mac || mac != has("-m=mac") {
				return false
			}
			n := 4
			if mac {
				n = 5
				if src {
					n++
				}
			}
			if len(strings.Fields(norm)) != n || len(row) != 2*n {
				return false
			}
			var pair leashEndpoint
			for _, f := range strings.Fields(norm) {
				if value, ok := strings.CutPrefix(f, "-s="); ok {
					pair.src = value
				}
				if value, ok := strings.CutPrefix(f, "-d="); ok {
					pair.dst = value
				}
			}
			if !src {
				pair.src = pair.dst
			}
			_, valid := canonicalLeashEndpoint(pair)
			return valid
		}
		return !src && mac != dst && (!mac || has("-m=mac")) && has("-m=mark") && has(fmt.Sprintf("!--mark=%x/%x", v6LeashDefaultMark&mask, mask)) && len(strings.Fields(norm)) == 5+extra
	}
	return false
}

func tacticalPayload(chain, payload string) ([]byte, error) {
	prefix := "*mangle\n:" + chain + " - [0:0]\n"
	if !strings.HasPrefix(payload, prefix) || !strings.HasSuffix(payload, "COMMIT\n") {
		return nil, errors.New("标记表头或结尾错误")
	}
	body := strings.TrimSuffix(strings.TrimPrefix(payload, prefix), "COMMIT\n")
	for _, line := range strings.Split(body, "\n") {
		if line == "" {
			continue
		}
		row := strings.Fields(line)
		if len(row) < 4 || row[0] != "-A" || row[1] != chain || !tacticalOwnedRow(chain, row[2:]) {
			return nil, fmt.Errorf("%s 标记规则不受支持", chain)
		}
	}
	return []byte(payload), nil
}

type tacticalHooks struct {
	present [2]bool
	before  [2]int
}

var tacticalParents = [2]string{"FORWARD", "POSTROUTING"}

// 对应 -S 列表的插入位置。已有引用不能带选择条件，不能由外部链调用。
// POSTROUTING 是早期版本尝试的入口。xt_mac 不支持该 hook，新的双向
// 客户端标记只在 FORWARD 执行。旧入口只用于精确识别并删除。
func inspectTacticalHooks(img fwTableImage, chain string, active, first bool) (tacticalHooks, error) {
	var h tacticalHooks
	for _, row := range img.rows[chain] {
		if !tacticalOwnedRow(chain, row) {
			return h, fmt.Errorf("%s 上有未知规则", chain)
		}
	}
	for parent, rows := range img.rows {
		for _, row := range rows {
			if fwJumpTarget(row) == chain && (parent != "FORWARD" && parent != "POSTROUTING" || !fwExactHook(row, chain)) {
				return h, fmt.Errorf("%s 存在外部引用", chain)
			}
		}
	}
	for i, parent := range tacticalParents {
		rows := img.rows[parent]
		before, after, at := len(rows)+1, 0, 0
		for n, row := range rows {
			target := fwJumpTarget(row)
			pos := n + 1
			switch {
			case target == chain:
				if at != 0 || !img.declared[chain] {
					return h, fmt.Errorf("%s 入口缺少对应链或重复", chain)
				}
				at = pos
			case first && target == expressMangleChainName,
				parent == "POSTROUTING" && (target == "HNC_SAVE" || target == "HNC_EGRESS_FIX"),
				fwExactHook(row, target) && (target == "ACCEPT" || target == "RETURN" || target == "DROP"):
				before = min(before, pos)
			case !first && target == leashMangleChainName:
				after = pos
			}
		}
		if active && i == 0 && (before <= after || at != 0 && (at <= after || at >= before)) {
			return h, fmt.Errorf("%s 在 %s 的执行顺序冲突", chain, parent)
		}
		h.present[i] = at != 0
		h.before[i] = before
	}
	return h, nil
}

func applyTacticalFamily(proto, chain string, payload []byte, active, first bool) error {
	bin := v6ResolveRestoreBinFn(proto)
	read := func() (fwTableImage, tacticalHooks, error) {
		img, err := fwReadImage(bin, "mangle")
		if err != nil {
			return img, tacticalHooks{}, err
		}
		h, err := inspectTacticalHooks(img, chain, active, first)
		return img, h, err
	}
	img, h, err := read()
	if err != nil {
		return err
	}
	if !active && !img.declared[chain] {
		return nil
	}
	// 旧版可能在清空链后遗留 POSTROUTING 跳转。先摘除，否则内核
	// 会拒绝把带 mac 的规则原子提交到该链。重复或条件跳转已在预检阻止。
	if h.present[1] {
		if _, err := runSubtreeIptCmd(bin, "-t", "mangle", "-D", "POSTROUTING", "-j", chain); err != nil {
			return err
		}
		if img, h, err = read(); err != nil {
			return err
		}
		if h.present[1] {
			return fmt.Errorf("%s 旧入口撤销未确认", chain)
		}
	}
	if img.verifyPayload(payload) != nil {
		restore := v6ResolveRestoreBinFn(proto + "-restore")
		if restore == "" {
			return fmt.Errorf("%s-restore 不可用", proto)
		}
		if err := pipeIptablesRestoreWithTimeout(restore, payload, iptRestoreTimeout); err != nil {
			return err
		}
		if img, h, err = read(); err != nil {
			return err
		}
		if err := img.verifyPayload(payload); err != nil {
			return err
		}
	}
	if h.present[0] != active {
		args := []string{"-t", "mangle", "-D", "FORWARD"}
		if active {
			args = []string{"-t", "mangle", "-I", "FORWARD", strconv.Itoa(h.before[0])}
		}
		if _, err := runSubtreeIptCmd(bin, append(args, "-j", chain)...); err != nil {
			return err
		}
		if img, h, err = read(); err != nil {
			return err
		}
	}
	if h.present[0] != active || h.present[1] {
		return fmt.Errorf("%s FORWARD 入口或旧入口清理未确认", chain)
	}
	return img.verifyPayload(payload)
}

// 每次同步检查内核。相同快照只跳过重复写入，失败侧下次重试。
func syncTacticalMangle(dir, chain, v4, v6 string, active, insertTop bool) error {
	if dir == "" || chain != expressMangleChainName && chain != leashMangleChainName || insertTop != (chain == leashMangleChainName) {
		return errors.New("未知标记策略")
	}
	a, e := tacticalPayload(chain, v4)
	if e != nil {
		return e
	}
	b, e := tacticalPayload(chain, v6)
	if e != nil {
		return e
	}
	if !active && (strings.Contains(v4, "-A ") || strings.Contains(v6, "-A ")) {
		return errors.New("撤销载荷非空")
	}
	unlock, err := acquireNativeDataplaneLock(dir, "tactical_mangle")
	if err != nil {
		return err
	}
	defer unlock()
	err4 := applyTacticalFamily("iptables", chain, a, active, insertTop)
	var err6 error
	if need, _ := fwV6Needed(dir); need || !active && ipv6StackStateFn() != fwStackDisabled {
		err6 = applyTacticalFamily("ip6tables", chain, b, active, insertTop)
	}
	return errors.Join(err4, err6)
}
