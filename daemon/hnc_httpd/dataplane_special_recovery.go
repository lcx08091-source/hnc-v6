package main

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// 协议常量也供非 Linux 的离线报文测试使用。
const specialNLMExclusive = 0x0200 // Linux NLM_F_EXCL

func exclusiveSpecialAdd(msg []byte) []byte {
	if len(msg) < rtnlMsgHdrLen+rtnlTcMsgLen || binary.LittleEndian.Uint16(msg[4:]) != rtnlNewTClass {
		return nil
	}
	m := append([]byte(nil), msg...)
	binary.LittleEndian.PutUint16(m[6:], binary.LittleEndian.Uint16(m[6:])&^rtnlFReplace|rtnlFCreate|specialNLMExclusive)
	return m
}

// 仅适用于 nlSendVerifiedBatch(..., false)。该发送器遇错即停，NEWCLASS 不会跳过，
// 因而发送计数非零且第一条恰好是本类的独占 ADD 时才证明创建已经 ACK。
func specialFirstAddAck(n int, msgs [][]byte, idx int, classID uint32) bool {
	if n <= 0 || len(msgs) == 0 || idx <= 0 || classID>>16 != 1 {
		return false
	}
	m := msgs[0]
	return len(m) >= rtnlMsgHdrLen+rtnlTcMsgLen && binary.LittleEndian.Uint32(m) == uint32(len(m)) &&
		binary.LittleEndian.Uint16(m[4:]) == rtnlNewTClass && binary.LittleEndian.Uint16(m[6:]) == rtnlFRequest|rtnlFAck|rtnlFCreate|specialNLMExclusive &&
		int(int32(binary.LittleEndian.Uint32(m[20:]))) == idx && binary.LittleEndian.Uint32(m[24:]) == classID && binary.LittleEndian.Uint32(m[28:]) == rtnlHtbRootCls
}

func (s v6SpecialSlot) hasFW() bool { return s.all || s.ipv4 || s.ipv6 }

func (proof *v6SpecialSlot) matchesUnfinished(c HTBClassStat, leaf uint32, kind string) bool {
	if proof == nil {
		return false
	}
	p := proof.class
	return c.HandleRaw == p.HandleRaw && c.ParentRaw == rtnlHtbRootCls && p.ParentRaw == c.ParentRaw && c.Prio == p.Prio &&
		c.RateBps == p.RateBps && c.CeilBps == p.CeilBps && c.RateBps != 0 &&
		(leaf == 0 || proof.hasFW() && leaf == proof.leafHandle && kind == proof.leafKind)
}

// 调用者仍持有同一 TC 锁。proof 只能来自删除前已证实的完整归属，或刚获得独占 ADD
// 回执的新类。此证据只供一次补偿使用，不能保存或跨重启重放。若任一 FW 仍在，
// 下次正常回放就能补全签名，不在失败路径代替调用者再做一次功能变更。
func cleanupInterruptedSpecial(dir, iface string, idx, fd int, spec v6SpecialClassSpec, proof v6SpecialSlot, same func() bool, send func([][]byte, []string) error) error {
	id := proof.class.HandleRaw
	legacy := id != 0 && id == spec.legacyClassID
	if dir == "" || spec.classID != rtnlHtbRootMaj|uint32(v6LeashClassMinor) && spec.classID != rtnlHtbRootMaj|uint32(v6ExpressClassMinor) ||
		spec.unfinishedClass != nil || same == nil || send == nil || idx <= 0 || !isValidHotspotIfaceName(iface) || id == 0 || id != spec.classID && !legacy ||
		legacy && (!proof.all && !(proof.ipv4 && proof.ipv6) || proof.leafHandle != spec.legacyLeaf) ||
		!proof.hasFW() && proof.leafHandle != 0 || !same() {
		return errors.New("tc: incomplete recovery evidence or generation changed")
	}
	lookup := func(state v6SpecialState) v6SpecialSlot {
		if legacy {
			return state.legacy
		}
		return state.target
	}
	spec.unfinishedClass = &proof
	state, err := inspectV6SpecialClass(dir, iface, idx, fd, spec)
	if err != nil {
		return fmt.Errorf("tc: cannot verify interrupted class: %w", err)
	}
	victim := lookup(state)
	if victim.absent() || victim.hasFW() {
		return nil
	}
	if !proof.matchesUnfinished(victim.class, victim.leafHandle, victim.leafKind) || !same() {
		return errors.New("tc: interrupted class changed")
	}
	var msgs [][]byte
	var lines []string
	if victim.leafHandle != 0 {
		msgs = append(msgs, buildDelQdiscMsg(rtnlNextSeq(), idx, id, victim.leafHandle))
		lines = append(lines, fmt.Sprintf("qdisc del dev %s parent 1:%x handle %x:", iface, id&0xffff, victim.leafHandle>>16))
	}
	msgs = append(msgs, buildDelClassMsg(rtnlNextSeq(), idx, rtnlHtbRootCls, id))
	lines = append(lines, fmt.Sprintf("class del dev %s parent 1:1 classid 1:%x", iface, id&0xffff))
	err = send(msgs, lines)
	if !same() {
		return errors.Join(err, errors.New("tc: generation changed during recovery"))
	}
	spec.unfinishedClass = nil
	after, e := inspectV6SpecialClass(dir, iface, idx, fd, spec)
	if e != nil {
		return errors.Join(err, fmt.Errorf("tc: failed recovery readback: %w", e))
	}
	if !lookup(after).absent() || !same() {
		return errors.Join(err, errors.New("tc: interrupted class removal not verified"))
	}
	return err
}
