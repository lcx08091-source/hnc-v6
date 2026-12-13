//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// 先解码整个批次，避免在已发送部分命令后才发现后续消息畸形。
// 所有键均带接口索引，AP 与 IFB 的同一个 classid 不共享限速值。
type tcBatchKey struct {
	idx int
	id  uint32
}

type tcBatchOp struct {
	msg            []byte
	kind           uint16
	idx            int
	parent, handle uint32
	class          HTBClassStat
	leaf           string
	filter         tcIngressFilter
}

func decodeTCBatchOp(m []byte) (tcBatchOp, error) {
	var op tcBatchOp
	if len(m) < rtnlMsgHdrLen+rtnlTcMsgLen || int(binary.LittleEndian.Uint32(m)) != len(m) {
		return op, errors.New("tc: malformed batch message")
	}
	op.msg = m
	op.kind = binary.LittleEndian.Uint16(m[4:])
	op.idx = int(int32(binary.LittleEndian.Uint32(m[20:])))
	op.handle = binary.LittleEndian.Uint32(m[24:])
	op.parent = binary.LittleEndian.Uint32(m[28:])
	a, ok := readTCFilterAttrs(m[rtnlMsgHdrLen+rtnlTcMsgLen:])
	if op.idx <= 0 || !ok || op.parent>>16 != 1 {
		return op, errors.New("tc: invalid batch interface, parent or attributes")
	}
	switch op.kind {
	case rtnlNewTClass, rtnlDelTClass:
		if op.kind == rtnlDelTClass && op.handle == rtnlHtbRootMaj|rtnlDefMinor {
			return op, errors.New("tc: refusing default class removal")
		}
		if op.handle>>16 != 1 || op.handle == rtnlHtbRootMaj || op.handle == rtnlHtbRootCls || op.handle == op.parent {
			return op, errors.New("tc: invalid child class")
		}
		if op.kind == rtnlNewTClass {
			cs, err := parseTCClassDumpMsgs(m, op.idx)
			if err != nil {
				return op, err
			}
			op.class = cs[formatTCHandle(op.handle)]
			if op.class.RateBps == 0 || op.class.CeilBps < op.class.RateBps {
				return op, errors.New("tc: invalid HTB class rates")
			}
		}
	case rtnlNewQdisc, rtnlDelQdisc:
		if op.handle == 0 || op.handle == rtnlHtbRootMaj || op.parent == rtnlHtbRootMaj || op.parent == rtnlHtbRootCls {
			return op, errors.New("tc: invalid leaf target")
		}
		if op.kind == rtnlNewQdisc {
			op.leaf = rtnlCString(a[rtnlTcaKind])
			switch op.leaf {
			case "fq_codel", "fq", "sfq", "pfifo":
			default:
				return op, fmt.Errorf("tc: unsupported batch qdisc %q", op.leaf)
			}
		}
	case rtnlNewTFilter:
		var fs []tcIngressFilter
		if _, err := parseTCFilterChunk(m, 0, op.idx, op.parent, &fs); err != nil {
			return op, err
		}
		if len(fs) != 1 {
			return op, errors.New("tc: invalid filter")
		}
		f := fs[0]
		if f.hasActions || f.classID>>16 != 1 || (f.kind != "fw" && f.kind != "u32") ||
			(f.kind == "fw" && (f.handle == 0 || f.handle&^f.markMask != 0)) ||
			(f.kind == "u32" && f.selector == "") {
			return op, errors.New("tc: invalid batch classifier")
		}
		op.filter = f
	case rtnlDelTFilter:
		if kind := rtnlCString(a[rtnlTcaKind]); op.handle == 0 || (kind != "fw" && kind != "u32") {
			return op, errors.New("tc: refusing unscoped filter deletion")
		}
		info := binary.LittleEndian.Uint32(m[32:])
		op.filter = tcIngressFilter{handle: op.handle, kind: rtnlCString(a[rtnlTcaKind]), priority: uint16(info >> 16), protocol: rtnlHtons(uint16(info))}
	default:
		return op, fmt.Errorf("tc: unsupported batch message %d", op.kind)
	}
	if op.kind == rtnlNewTFilter || op.kind == rtnlDelTFilter {
		p := op.filter.protocol
		if op.filter.priority == 0 || (p != rtnlEthPAll && p != rtnlEthPIP && p != rtnlEthPIPv6) {
			return op, errors.New("tc: invalid filter protocol or priority")
		}
	}
	return op, nil
}

func decodeTCBatch(msgs [][]byte) ([]tcBatchOp, error) {
	ops := make([]tcBatchOp, 0, len(msgs))
	for i, m := range msgs {
		op, err := decodeTCBatchOp(m)
		if err != nil {
			return nil, fmt.Errorf("batch[%d]: %w", i, err)
		}
		ops = append(ops, op)
	}
	return ops, nil
}

// 权限、超时和设备失效不能靠更改协议或队列类型修复。
func tcCompatErr(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EPROTONOSUPPORT) ||
		errors.Is(err, syscall.EAFNOSUPPORT)
}

type tcBatchTransport struct {
	fd, sent int
	ceil     map[tcBatchKey]uint64
	// 检查和记录实际生效的操作，包含拆开的两条过滤器及最终采用的队列类型。
	before func(tcBatchOp) (skip bool, err error)
	after  func(tcBatchOp)
}

func (tr *tcBatchTransport) issue(op tcBatchOp) error {
	skip := false
	if tr.before != nil {
		var err error
		if skip, err = tr.before(op); err != nil {
			return err
		}
	}
	if !skip {
		err := nlBatchSendAckFn(tr.fd, op.msg, binary.LittleEndian.Uint32(op.msg[8:]))
		if err == nil {
			tr.sent++
		} else if !(op.kind == rtnlDelTFilter || op.kind == rtnlDelTClass || op.kind == rtnlDelQdisc) || !limitDelAbsent(err) {
			return err
		}
	}
	if tr.after != nil {
		tr.after(op)
	}
	return nil
}

func (op tcBatchOp) withProto(proto, priority uint16) tcBatchOp {
	op.msg = append([]byte(nil), op.msg...)
	binary.LittleEndian.PutUint32(op.msg[8:], rtnlNextSeq())
	binary.LittleEndian.PutUint32(op.msg[32:], uint32(priority)<<16|uint32(rtnlHtons(proto)))
	op.filter.priority, op.filter.protocol = priority, proto
	return op
}

func (tr *tcBatchTransport) apply(op tcBatchOp) error {
	err := tr.issue(op)
	if err == nil {
		switch op.kind {
		case rtnlNewTClass:
			tr.ceil[tcBatchKey{op.idx, op.handle}] = op.class.CeilBps
		case rtnlDelTClass:
			delete(tr.ceil, tcBatchKey{op.idx, op.handle})
		}
		return nil
	}
	if !tcCompatErr(err) {
		return err
	}
	if op.kind == rtnlNewTFilter && op.filter.protocol == rtnlEthPAll {
		p := op.filter.priority
		if err = tr.issue(op.withProto(rtnlEthPIP, p)); err != nil {
			return fmt.Errorf("IPv4 split: %w", err)
		}
		if err = tr.issue(op.withProto(rtnlEthPIPv6, fallbackIPv6FilterPrio(op.parent, p))); err != nil {
			return fmt.Errorf("IPv6 split: %w", err)
		}
		return nil
	}
	// 显式关闭 AQM 的 pfifo 不应在报错时被换成其他队列。
	if op.kind != rtnlNewQdisc || op.leaf != "fq_codel" {
		return err
	}
	for _, kind := range []string{"fq_codel", "fq", "sfq", "pfifo"} {
		seq := rtnlNextSeq()
		op.leaf = kind
		switch kind {
		case "fq_codel":
			op.msg = buildFqCodelLeafMsg(seq, op.idx, op.parent, op.handle, false)
		case "pfifo":
			op.msg = buildPfifoScaledLeafMsg(seq, op.idx, op.parent, op.handle, tr.ceil[tcBatchKey{op.idx, op.parent}])
		default:
			op.msg = buildSimpleKindLeafMsg(seq, op.idx, op.parent, op.handle, kind)
		}
		if err = tr.issue(op); !tcCompatErr(err) {
			return err
		}
	}
	return fmt.Errorf("leaf fallback exhausted: %w", err)
}

func (tr *tcBatchTransport) send(ops []tcBatchOp, bestEffort bool) (int, error) {
	tr.ceil = make(map[tcBatchKey]uint64)
	var failures []error
	for i, op := range ops {
		if err := tr.apply(op); err != nil {
			failures = append(failures, fmt.Errorf("batch[%d] ifindex %d parent %s: %w", i, op.idx, formatTCHandle(op.parent), err))
			// 父类失败会使后续子项安装到错误的树，不能继续。
			if !bestEffort || op.kind == rtnlNewTClass {
				break
			}
		}
	}
	return tr.sent, errors.Join(failures...)
}

// 仅供上层已有专用归属和读回逻辑的路径使用。通用批次须使用 nlSendVerifiedBatch。
func nlSendBatchWithCompatFallback(fd int, msgs [][]byte, bestEffort bool) (int, error) {
	ops, err := decodeTCBatch(msgs)
	if err != nil {
		return 0, err
	}
	return (&tcBatchTransport{fd: fd}).send(ops, bestEffort)
}
