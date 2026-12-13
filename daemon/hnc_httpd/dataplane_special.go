package main

// 只收窄根 fw 的匹配；iptables 和 BPF 仍只写原有 QoS 位。设备标志为 1 的包归设备子树。
const v6SpecialFilterMask = DefaultAppQoSMarkMask | DefaultDevMarkBase

// 两个专属类 1:8010 和 1:9990 共享 1:1，但各有不同的队列和根 fw 签名。
// legacyClassID=0 表示没有获准迁移旧 1:10。此时仍拒绝与新签名冲突的旧 fw。
type v6SpecialClassSpec struct {
	classID, leafHandle, mark, mask uint32
	prio4, prio6                    uint16
	legacyClassID, legacyLeaf       uint32
	unfinishedClass                 *v6SpecialSlot // 仅供同一持锁事务补偿，常规读回必须为空。
}
type v6SpecialState struct {
	root, def      HTBClassStat
	target, legacy v6SpecialSlot
}
type v6SpecialSlot struct {
	class                    HTBClassStat
	leafHandle               uint32
	leafKind                 string
	all, ipv4, ipv6          bool
	oldAll, oldIPv4, oldIPv6 bool
}

func (s v6SpecialSlot) oldMask() bool { return s.oldAll || s.oldIPv4 || s.oldIPv6 }

func (s v6SpecialSlot) absent() bool {
	return s.class.HandleRaw == 0 && s.leafHandle == 0 && !s.all && !s.ipv4 && !s.ipv6
}

// 生产调用持有同一把 TC 目录锁，fd < 0 代表走受限设备上的 tc 文本回读。
var inspectV6SpecialClass = readV6SpecialClass
