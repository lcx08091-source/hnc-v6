package main

import (
	"errors"
	"strings"
	"syscall"
)

// 只有此错误表示 police 尚未改变任何系统状态，调用者可安全切换兼容实现。
var errLimitPolicePreflight = errors.New("ingress police preflight")
var errLimitChanged = errors.New("设备限速或队列占用已更改")

// dataplane_limit_result.go — HNC-08: 单设备限速原生写入的步骤记录 / 补偿 / 核验。
//
// 背景(交接清单 HNC-08): 设备原生写入先改配置和防火墙, 再处理下行及上行。
// 若下行已变、上行失败, 局部 rollback 只恢复设备记录和防火墙, 没有恢复已改的下行队列;
// 清除路径也忽略部分上行删除和重置的错误 —— 最终可能留下与配置不同步的内核队列。
//
// 这里把「本次操作做过哪些步骤 / 失败后如何补偿 / 补偿后是否读回核验」做成结构化结果:
//   - 只补偿本操作拥有的变更(未触碰的方向不动; 共享子树只恢复默认速率, 不删队列);
//   - 补偿前确认接口没变(接口变化时绝不碰新接口上的其他设备), 且补偿幂等(已回到目标态则跳过);
//   - 已不存在(ENOENT/ESRCH)不算失败, 真实失败必须报告;
//   - 补偿或核验没能回到上一次有效状态 → 明确标为待修复(PendingRepair), 禁止静默成功。
//
// 本文件不带构建标签: Linux / Android 真实现与 !linux 编译桩共用同一套判定。

const (
	limitStepFirewall = "firewall"
	limitStepDown     = "down"
	limitStepUp       = "up"
)

const (
	limitUpModeIFB    = "ifb"
	limitUpModePolice = "police"
	limitUpModeNone   = "none"
)

// limitPrevKernel 本次操作之前的有效内核状态(只记录本操作会碰的类)。
type limitPrevKernel struct {
	Iface    string
	Ifidx    int
	IfbIdx   int
	Minor    uint16
	MarkVal  uint32
	MarkMask uint32
	IP       string

	QoS         tcQoSConfig
	DownScale   int
	ChildBps    uint64
	SharedUp    bool
	DownKnown   bool
	DownExisted bool
	DownBps     uint64

	UpKnown   bool
	UpExisted bool
	UpBps     uint64
	UpMode    string
}

// limitNativeResult 原生限速写入 / 清理的结构化结果。
type limitNativeResult struct {
	OK     bool
	Detail string
	Steps  map[string]string

	// 本次操作实际触碰过的内核方向(补偿只还原这些)。
	DownTouched bool
	UpTouched   bool

	Compensated   bool
	CompensateErr string
	Verified      bool
	VerifyErr     string

	// PendingRepair: 补偿或核验没能回到上一次有效状态 → 明确标为待修复(可重试)。
	Precondition  string
	Busy          bool
	PoliceTouched bool
	PendingRepair bool
	Cause         string
}

func (r *limitNativeResult) mark(step, state string) {
	if r.Steps == nil {
		r.Steps = make(map[string]string, 3)
	}
	r.Steps[step] = state
}

// limitDelAbsent 区分「已不存在」与「真实失败」: 已不存在不算失败。
func limitDelAbsent(err error) bool {
	return err == nil || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH)
}

// nativeTCAbsentErr 判定 tc filter del 的失败是否只是「本来就不存在」。
func nativeTCAbsentErr(err error) bool {
	if err == nil {
		return true
	}
	// 只认内核明确的 ENOENT/ESRCH。tc 本身缺失、设备消失、语法错误及 EINVAL 不能视作清理成功。
	s := strings.ToLower(strings.TrimSpace(err.Error()))
	return strings.HasSuffix(s, "rtnetlink answers: no such file or directory") ||
		strings.HasSuffix(s, "rtnetlink answers: no such process") ||
		strings.HasSuffix(s, "error: filter with specified priority/protocol not found.")
}

// limitRateMatch 读回速率是否与期望一致(允许 2% 误差, 覆盖 Shell 与原生换算差异)。
func limitRateMatch(got, want uint64) bool {
	if want == 0 {
		return got == 0
	}
	if got == want {
		return true
	}
	diff := got
	if got > want {
		diff = got - want
	} else {
		diff = want - got
	}
	return diff <= want/50 // 2%
}

// 以操作前的接口和 mark 定位原队列，防止脚本回退丢失身份或读到重建后的其他设备。
type clearTarget struct {
	iface                string
	idx, ifb, mid        int
	sharedDown, sharedUp bool
}

// 隔离测试只替换实际 HTB 读写，恢复汇总、重试与状态判断仍走正式路径。
var v6CleanupOwnedHTBFn = cleanupOwnedHTB

// NativeFullRestoreV6 已持有 tc_action.lock。
var v6ReconcileRestoreFn = func(s *server) (V6MultiIfaceSnapshot, error) { return s.reconcileMultiDownstreamV6(true) }
