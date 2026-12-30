package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 接口同名、同 ifindex 并不证明仍是原来的树。临时补偿证据也不能跨锁传递。
func expressGeneration(dir, iface string) (dpTierSignature, error) {
	names := [4]string{"tc_action.lock/owner", "tc_ifindex_" + iface, "tc_root_owned_" + iface, "tc_mq_child_" + iface}
	if iface == "ifb0" {
		names[1] = "tc_ifb_root_ifb0"
	}
	var gen dpTierSignature
	for i, name := range names {
		st, err := os.Lstat(filepath.Join(dir, "run", name))
		if err != nil && !os.IsNotExist(err) {
			return gen, err
		}
		gen.files[i] = st
	}
	return gen, nil
}

// 1:10 也可能是普通设备。只有持锁快照中的完整旧签名可证明本轮拆到一半的
// 剩余子集；新增协议、不同掩码、替换队列、速率改变等均不得在此复用。
func (proof *v6SpecialSlot) matchesInterruptedLegacy(now v6SpecialSlot) bool {
	return proof != nil && (proof.all || proof.ipv4 && proof.ipv6) &&
		proof.class.HandleRaw == rtnlHtbRootMaj|uint32(v6ExpressLegacyClassMinor) &&
		now.leafHandle != 0 && proof.matchesUnfinished(now.class, now.leafHandle, now.leafKind) &&
		now.hasFW() && (!now.all || proof.all && now.oldAll == proof.oldAll) &&
		(!now.ipv4 || proof.ipv4 && now.oldIPv4 == proof.oldIPv4) &&
		(!now.ipv6 || proof.ipv6 && now.oldIPv6 == proof.oldIPv6)
}

type expressWrite struct {
	expressSide
	expressChange
	added bool
}

// 独占 ADD 的预期形状与实际后端单位一致。脚本走整数 kbit，不能把除法余数
// 当作另一个进程留下的速率，也不能用容差猜测无签名类的归属。
func (s expressSide) newClassProof(fd int) v6SpecialSlot {
	ceil := s.root
	if fd < 0 {
		ceil = ceil / 125 * 125
	}
	rate := htbExpressGuarantee(ceil)
	if htbSharedDefault(s.before.def) {
		// 共享保底精确到 bit，不能在 tc 批处理路径取整到 0 kbit。
		rate = htbSharedRate
	} else if fd < 0 {
		rate = rate / 125 * 125
	}
	return v6SpecialSlot{class: HTBClassStat{HandleRaw: s.spec.classID, ParentRaw: rtnlHtbRootCls, RateBps: rate, CeilBps: ceil}}
}

func (s expressSide) inspectPending(dir string, fd int, proof v6SpecialSlot) (v6SpecialState, error) {
	spec := s.spec
	spec.unfinishedClass = &proof
	now, e := inspectV6SpecialClass(dir, s.iface, s.idx, fd, spec)
	if e == nil && (now.root.RateBps != s.before.root.RateBps || now.root.CeilBps != s.before.root.CeilBps) {
		e = fmt.Errorf("护航根速率已改变: %s", s.iface)
	}
	return now, e
}

type expressSend func([][]byte, []string) (int, error)

func (w expressWrite) recover(dir string, fd int, batchStarted bool, same func() bool, send expressSend) error {
	var proof v6SpecialSlot
	if w.added {
		proof = w.newClassProof(fd)
	} else if batchStarted && !w.enable {
		proof = w.before.target
	}
	legacy := batchStarted && !w.before.legacy.absent()
	if proof.absent() && !legacy {
		return nil
	}
	if !same() {
		return errors.New("护航期间代次改变，未执行补偿")
	}

	// 先挂新类签名，再拆旧类。同一侧至多有一个半成品。普通核验同时检查
	// 两个槽，所以仅在新类证据无法解释现状时，才尝试同轮的旧类证据。
	var now v6SpecialState
	var err error
	if !proof.absent() {
		now, err = w.inspectPending(dir, fd, proof)
	}
	if legacy && (proof.absent() || err != nil) {
		proof = w.before.legacy
		st, e := w.inspectPending(dir, fd, proof)
		if e != nil {
			return errors.Join(err, e)
		}
		now, err = st, nil
	}
	if err != nil {
		return err
	}
	slot := now.target
	legacy = proof.class.HandleRaw == w.spec.legacyClassID
	if legacy {
		slot = now.legacy
	}
	if slot.absent() {
		return nil
	}
	if slot.hasFW() {
		if !legacy || slot.all || slot.ipv4 && slot.ipv6 {
			// 完整旧槽或仍可辨认的新槽由下次正常重放接手。
			return nil
		}
		if !proof.matchesInterruptedLegacy(slot) || !same() {
			return errors.New("旧护航签名或代次已改变")
		}
		var c expressChange
		c.removeSlotFW(w.expressSide, slot, true)
		if _, e := send(c.msgs, c.lines); e != nil {
			return e
		}
	}
	return cleanupInterruptedSpecial(dir, w.iface, w.idx, fd, w.spec, proof, same, func(msgs [][]byte, lines []string) error {
		_, err := send(msgs, lines)
		return err
	})
}

func executeExpress(a *DataplaneActor, h dpTierHooks, dir string, fd int, sides []expressSide, sig dpTierSignature) (wrote bool, err error) {
	verify := func() error { return verifyExpressGeneration(h, dir, sides, sig) }
	same := func() bool { return verify() == nil }
	if err = verify(); err != nil {
		return false, err
	}
	tc := ""
	if fd < 0 {
		tc = h.resolveBin("tc")
	}
	send := func(msgs [][]byte, lines []string) (int, error) {
		if e := verify(); e != nil {
			return 0, e
		}
		if fd >= 0 {
			wrote = true
			a.nlOpsTotal.Add(1)
			return h.applyBatchOnSock(fd, msgs)
		}
		if tc == "" {
			return 0, errors.New("护航缺少 tc 命令")
		}
		// 禁止 -force 和跨后端重放：复位失败必须保留签名，旧掩码迁移
		// 失败必须停止拆下一族。tc -batch 遇到首个错误即返回。
		wrote = true
		a.tier3Batches.Add(1)
		return 0, h.runTier3Cmd(tc, []string{"-batch", "-"}, []byte(strings.Join(lines, "\n")+"\n"))
	}
	tick := readPschedTickInUsec()
	var writes []expressWrite
	for _, s := range sides {
		msgs, lines := s.plan(dir, fd, tick)
		if len(msgs) > 0 {
			writes = append(writes, expressWrite{expressSide: s, expressChange: expressChange{msgs, lines}})
		}
	}
	if len(writes) == 0 {
		a.dedupHits.Add(1)
		return false, nil
	}
	batchStarted := false
	defer func() {
		if err == nil || !wrote {
			return
		}
		for _, w := range writes {
			if e := w.recover(dir, fd, batchStarted, same, send); e != nil {
				err = errors.Join(err, fmt.Errorf("护航 %s 中断后核验: %w", w.iface, e))
			}
		}
	}()
	var batch expressChange
	for i := range writes {
		w := &writes[i]
		if w.enable && w.before.target.absent() {
			// 每个新增类的第一条 ACK 单独归属，不借用另一侧成功的发送计数。
			if !strings.HasPrefix(w.lines[0], "class add dev "+w.iface+" parent 1:1 classid 1:8010 htb ") {
				return wrote, errors.New("缺少护航类独占创建指令")
			}
			n, e := send(w.msgs[:1], w.lines[:1])
			w.added = fd < 0 && e == nil || fd >= 0 && n == 1 && specialFirstAddAck(n, w.msgs[:1], w.idx, w.spec.classID)
			if e != nil {
				return wrote, e
			}
			if !w.added || !same() {
				return wrote, fmt.Errorf("护航 %s 缺少有效创建回执", w.iface)
			}
			proof := w.newClassProof(fd)
			now, e := w.inspectPending(dir, fd, proof)
			if e != nil {
				return wrote, e
			}
			if now.target.hasFW() || !proof.matchesUnfinished(now.target.class, now.target.leafHandle, now.target.leafKind) {
				return wrote, fmt.Errorf("护航 %s 新建类读回不符", w.iface)
			}
			// 独占创建不会改变默认类或旧 1:10。若其间出现其他写者，不能沿用旧快照做删除或复位。
			d, prior := now.def, w.before.def
			old, current := w.before.legacy, now.legacy
			if d.RateBps != prior.RateBps || d.CeilBps != prior.CeilBps || d.Prio != prior.Prio ||
				!old.absent() && !old.matchesInterruptedLegacy(current) || !current.absent() && !current.matchesInterruptedLegacy(old) {
				return wrote, fmt.Errorf("护航 %s 期间默认类或旧类发生改变", w.iface)
			}
			w.msgs, w.lines = w.msgs[1:], w.lines[1:]
		}
		batch.msgs = append(batch.msgs, w.msgs...)
		batch.lines = append(batch.lines, w.lines...)
	}
	// 稳态仅对已有类应用一次批处理。双端冷启动另有每侧一次独占 ADD。
	batchStarted = true
	if _, e := send(batch.msgs, batch.lines); e != nil {
		return wrote, e
	}
	for _, s := range sides {
		st, e := inspectV6SpecialClass(dir, s.iface, s.idx, fd, s.spec)
		if e != nil {
			return wrote, e
		}
		if !s.satisfied(st) {
			return wrote, fmt.Errorf("护航队列、分类器或速率未确认: %s", s.iface)
		}
	}
	return wrote, verify()
}
