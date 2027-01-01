//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"hnc.io/dpid/tcpath"
)

// tc filter 的 TCA_OPTIONS 内按分类器分别编号。只沿 UAPI 指定的层级解码；
// 厂商的 BPF 程序名、cookie、说明文字里也可能出现 ifb0/mirred/police 字样。
type tcFilterAttrs map[uint16][]byte

func readTCFilterAttrs(buf []byte) (tcFilterAttrs, bool) {
	return decodeTCFilterAttrs(buf, false)
}

func decodeTCFilterAttrs(buf []byte, root bool) (tcFilterAttrs, bool) {
	attrs := make(tcFilterAttrs)
	for len(buf) > 0 {
		if len(buf) < rtnlAttrHdr {
			return nil, false
		}
		n := int(binary.LittleEndian.Uint16(buf))
		if n < rtnlAttrHdr || n > len(buf) {
			return nil, false
		}
		kind := binary.LittleEndian.Uint16(buf[2:]) & nlaTypeMask
		// 根分类器的签名不能由后一个属性覆盖前一个，尤其不能漏掉动作或链号。
		if root && (kind == rtnlTcaKind || kind == rtnlTcaOptions || kind == 11) && attrs[kind] != nil {
			return nil, false
		}
		attrs[kind] = buf[rtnlAttrHdr:n]
		buf = buf[min(len(buf), rtnlAlign(n)):]
	}
	return attrs, true
}

func (a tcFilterAttrs) u32(attr uint16) uint32 {
	if b := a[attr]; len(b) == 4 {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

// 独立于 tc 的文本显示。协议、优先级和 police 参数也用于切换上行路径及清除时的归属核验。
type tcIngressFilter struct {
	priority, protocol        uint16
	handle, markMask, classID uint32
	kind                      string
	redirect                  int
	hncBPF                    bool
	police, drop              bool
	policeIndex               uint32
	rate                      uint64 // 字节/秒
	source, destination       string
	selector                  string // u32 固定偏移键，含掩码、值和偏移，用于批次归属与回读。
	hasActions                bool
	hash, matchAny            bool
	conditional               bool // 额外选择器、混合动作或跳过软件分类，不能保证全入口覆盖。
}

func (f *tcIngressFilter) parsePolice(data []byte) bool {
	attrs, ok := readTCFilterAttrs(data)
	if !ok {
		return false
	}
	// TCA_POLICE_TBF(struct tc_police)，action 在偏移 4，rate.rate 在 28。
	tbf := attrs[1]
	if len(tbf) < 32 {
		return false
	}
	f.police = true
	f.policeIndex = binary.LittleEndian.Uint32(tbf)
	f.drop = binary.LittleEndian.Uint32(tbf[4:]) == 2 // TC_ACT_SHOT
	f.rate = uint64(binary.LittleEndian.Uint32(tbf[28:]))
	if rate64 := attrs[8]; len(rate64) == 8 {
		f.rate = binary.LittleEndian.Uint64(rate64)
	} // TCA_POLICE_RATE64
	return true
}

func (f *tcIngressFilter) parseActions(data []byte) bool {
	list, ok := readTCFilterAttrs(data)
	if !ok {
		return false
	}
	if len(list) != 1 {
		f.conditional = true
	}
	// 按执行顺序解析，防止同一个报文因 map 遍历顺序不同而得出不同结论。
	for i := 1; i <= len(list); i++ {
		entry, exists := list[uint16(i)]
		if !exists {
			return false
		}
		act, ok := readTCFilterAttrs(entry)
		if !ok {
			return false
		}
		switch rtnlCString(act[1]) { // TCA_ACT_KIND、TCA_ACT_OPTIONS
		case "mirred":
			opts, ok := readTCFilterAttrs(act[2])
			if !ok || len(opts[2]) < 28 {
				return false
			}
			// TCA_MIRRED_PARMS(struct tc_mirred)：tc_gen 后依次为 eaction 和 ifindex。
			parms := opts[2]
			if binary.LittleEndian.Uint32(parms[8:]) == 4 && binary.LittleEndian.Uint32(parms[20:]) == 1 { // TCA_EGRESS_REDIR；镜像不构成重定向
				f.redirect = int(int32(binary.LittleEndian.Uint32(parms[24:])))
			}
		case "police":
			if !f.parsePolice(act[2]) {
				return false
			}
		}
	}
	return true
}

// 仅承认在源地址固定偏移上的完整 /32 或 /128 条件。其它 u32 选择器不作为本设备依据。
func ingressSource(sel []byte, proto uint16) string {
	return u32ExactAddress(sel, proto, true)
}

func u32ExactAddress(sel []byte, proto uint16, source bool) string {
	if len(sel) < rtnlU32SelHdrSize || sel[0] != rtnlTcU32Terminal {
		return ""
	}
	n, offset := 1, rtnlIPv4SrcOff
	if proto == rtnlEthPIPv6 {
		n, offset = 4, 8
	} else if proto != rtnlEthPIP {
		return ""
	}
	if !source {
		offset += 4 * n
	}
	if int(sel[2]) != n || len(sel) < rtnlU32SelHdrSize+n*rtnlU32KeySize {
		return ""
	}
	addr := make(net.IP, 4*n)
	for i := 0; i < n; i++ {
		key := sel[rtnlU32SelHdrSize+i*rtnlU32KeySize:]
		if binary.LittleEndian.Uint32(key) != 0xffffffff || binary.LittleEndian.Uint32(key[8:]) != uint32(offset+4*i) || binary.LittleEndian.Uint32(key[12:]) != 0 {
			return ""
		}
		copy(addr[4*i:], key[4:8])
	}
	return addr.String()
}

// HNC 生成的固定偏移键不使用动态偏移、哈希或链接。不要把具有额外条件的
// u32 规则（如仅某端口）误当成整段地址规则。忽略无语义的头部填充字节。
func fixedU32Selector(sel []byte) string {
	if len(sel) < rtnlU32SelHdrSize || sel[0] != rtnlTcU32Terminal || sel[2] == 0 ||
		len(sel) != rtnlU32SelHdrSize+int(sel[2])*rtnlU32KeySize {
		return ""
	}
	keys := sel[rtnlU32SelHdrSize:]
	for i := 0; i < len(keys); i += rtnlU32KeySize {
		if binary.LittleEndian.Uint32(keys[i+12:]) != 0 {
			return ""
		}
	}
	return string(keys)
}

func (f *tcIngressFilter) parseOptions(data []byte) bool {
	var act, police uint16
	switch f.kind {
	case "u32":
		act, police = 7, 6 // TCA_U32_ACT / POLICE；2 是 TCA_U32_HASH
	case "fw":
		act, police = 4, 2
	case "bpf":
		act, police = 1, 2
	case "matchall":
		act = 2
	case "flower":
		act = 3
	default:
		return true // 不解读其它分类器的私有结构
	}
	a, ok := readTCFilterAttrs(data)
	if !ok {
		return false
	}
	switch f.kind {
	case "u32":
		f.hash = a.u32(4) > 0 && a[rtnlTcaU32Sel] == nil
		sel := a[rtnlTcaU32Sel]
		f.selector = fixedU32Selector(sel)
		f.matchAny = tcpath.U32Any(sel)
		f.conditional = a[3] != nil || a[8] != nil || a[10] != nil || a.u32(11)&2 != 0
		f.source = ingressSource(sel, f.protocol)
		f.destination = u32ExactAddress(sel, f.protocol, false)
		f.classID = a.u32(rtnlTcaU32ClassID)
		f.hasActions = a[act] != nil || a[police] != nil || a[3] != nil || a[8] != nil || a[10] != nil || a.u32(11)&2 != 0 // LINK、INDEV、MARK、SKIP_SW。

	case "matchall":
		f.classID = a.u32(1)
		f.matchAny = true
		f.conditional = a.u32(3)&2 != 0
		f.hasActions = a[act] != nil
	case "fw":
		f.markMask = a.u32(rtnlTcaFwMask)
		f.classID = a.u32(rtnlTcaFwClassID)
		f.hasActions = a[act] != nil || a[police] != nil || a[3] != nil
	case "bpf":
		// TCA_BPF_NAME 与 TCA_BPF_FLAGS。对应 hnc_clsact_ctl 安装的入口程序。
		f.hncBPF = rtnlCString(a[7]) == "hnc_clsact" && a.u32(8)&1 != 0
	}
	if police != 0 && a[police] != nil && !f.parsePolice(a[police]) {
		return false
	}
	return a[act] == nil || f.parseActions(a[act])
}

func (f tcIngressFilter) summary(ifb int) string {
	proto := fmt.Sprintf("0x%04x", f.protocol)
	switch f.protocol {
	case rtnlEthPAll:
		proto = "all"
	case rtnlEthPIP:
		proto = "ip"
	case rtnlEthPIPv6:
		proto = "ipv6"
	}
	s := fmt.Sprintf("filter parent ffff: protocol %s pref %d %s handle 0x%x", proto, f.priority, f.kind, f.handle)
	if f.hncBPF {
		s += " hnc_clsact direct-action"
	}
	if f.kind == "u32" && f.matchAny {
		s += " match 00000000/00000000 at 0"
	}
	if f.conditional || f.classID != 0 {
		s += " conditional"
	}
	if f.redirect > 0 && f.redirect == ifb {
		s += " action mirred (Egress Redirect to device ifb0)"
	} else if f.redirect > 0 {
		s += fmt.Sprintf(" action mirred (Egress Redirect to ifindex %d)", f.redirect)
	}
	if f.police {
		s += fmt.Sprintf(" police rate %dkbit", f.rate/125)
	}
	return s
}

func parseIngressFilterChunk(b []byte, seq uint32, ifidx int, filters *[]tcIngressFilter) (bool, error) {
	return parseTCFilterChunk(b, seq, ifidx, rtnlTcHIngress, filters)
}

func parseTCFilterChunk(b []byte, seq uint32, ifidx int, wantParent uint32, filters *[]tcIngressFilter) (bool, error) {
	for len(b) > 0 {
		if len(b) < rtnlMsgHdrLen {
			return false, errors.New("tc filter: truncated header")
		}
		n := int(binary.LittleEndian.Uint32(b))
		if n < rtnlMsgHdrLen || n > len(b) {
			return false, errors.New("tc filter: invalid length")
		}
		msg := b[:n]
		b = b[min(len(b), rtnlAlign(n)):]
		if seq != 0 && binary.LittleEndian.Uint32(msg[8:]) != seq {
			continue
		}
		kind := binary.LittleEndian.Uint16(msg[4:])
		if done, err := rtnlDumpFrameStatus(msg, kind); done || err != nil {
			return done, err
		}
		if kind != rtnlNewTFilter {
			continue
		}
		if len(msg) < rtnlMsgHdrLen+rtnlTcMsgLen {
			return false, errors.New("tc filter: truncated tcmsg")
		}
		if ifidx > 0 && int(int32(binary.LittleEndian.Uint32(msg[20:]))) != ifidx {
			continue
		}
		parent := binary.LittleEndian.Uint32(msg[28:])
		if wantParent == rtnlTcHIngress {
			if parent != 0xfffffff2 && parent != 0xffff0000 && parent != rtnlTcHIngress {
				continue
			}
		} else if parent != wantParent {
			continue
		}
		info := binary.LittleEndian.Uint32(msg[32:])
		root := parent == rtnlHtbRootMaj
		a, ok := decodeTCFilterAttrs(msg[rtnlMsgHdrLen+rtnlTcMsgLen:], root)
		if !ok || a[11] != nil && len(a[11]) != 4 {
			return false, errors.New("tc filter: malformed attributes")
		}
		if a.u32(11) != 0 {
			continue
		} // TCA_CHAIN：HNC 只使用默认链。
		f := tcIngressFilter{priority: uint16(info >> 16), protocol: rtnlHtons(uint16(info)), kind: rtnlCString(a[rtnlTcaKind]), handle: binary.LittleEndian.Uint32(msg[24:])}
		if f.priority == 0 || f.kind == "" || len(a[rtnlTcaOptions]) == 0 {
			continue
		}
		if !f.parseOptions(a[rtnlTcaOptions]) {
			return false, errors.New("tc filter: malformed options")
		}
		// 设备 fw 只写 CLASSID 和 MASK 两个 uint32。即便已识别的值相同，
		// 也不把额外条件、重复属性或未知动作当作无条件分类。
		if root && f.kind == "fw" && f.classID != 0 && f.markMask != 0 &&
			(len(a[rtnlTcaOptions]) != 2*(rtnlAttrHdr+4) || string(a[rtnlTcaKind]) != "fw\x00") {
			f.hasActions = true
		}
		*filters = append(*filters, f)
	}
	return false, nil
}

// 不能把不支持某个 parent 的空结果当成“没有过滤器”。先确定真实挂点，
// 仅接收完整的内核分片序列，失败时由上层决定是否改用脚本读取。
var nlReadIngressFiltersFn = nlReadIngressFilters

func nlReadIngressFilters(ifidx int) ([]tcIngressFilter, error) {
	if ifidx <= 0 {
		return nil, errors.New("tc filter: invalid ifindex")
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	qdiscs, err := rtnlDumpQdiscsOnSocket(fd, ifidx)
	if err != nil {
		return nil, err
	}
	var parent uint32
	for _, q := range qdiscs {
		switch q.kind {
		case "clsact":
			parent = 0xfffffff2
		case "ingress":
			parent = 0xffff0000
		}
	}
	if parent == 0 {
		return nil, nil
	}
	return nlReadTCFilters(fd, ifidx, parent)
}

func nlReadTCFilters(fd, ifidx int, parent uint32) ([]tcIngressFilter, error) {
	seq := rtnlNextSeq()
	req := rtnlBuildTCMsg(rtnlGetTFilter, rtnlFRequest|rtnlFDump, seq, ifidx, 0, parent, 0, nil)
	if err := rtnlSendtoRetry(fd, req); err != nil {
		return nil, err
	}
	var filters []tcIngressFilter
	buf := make([]byte, 65536)
	for chunks := 0; chunks < 256; {
		n, err := rtnlRecvKernel(fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n <= 0 {
			break
		}
		wantParent := parent
		if parent == 0xfffffff2 || parent == 0xffff0000 {
			wantParent = rtnlTcHIngress
		}
		done, err := parseTCFilterChunk(buf[:n], seq, ifidx, wantParent, &filters)
		if err != nil {
			return nil, err
		}
		if done {
			return filters, nil
		}
		chunks++
	}
	return nil, errors.New("tc filter: incomplete dump")
}

func summarizeIngressFilters(filters []tcIngressFilter, lines *[]string) {
	var ifb int
	for _, f := range filters {
		if f.redirect > 0 {
			ifb, _ = nlResolveIfaceIndexFn("ifb0")
			break
		}
	}
	for _, f := range filters {
		*lines = append(*lines, f.summary(ifb))
	}
}

func nlDumpIngressFilterSummary(ifindex int) string {
	filters, err := nlReadIngressFilters(ifindex)
	if err != nil {
		return ""
	}
	var lines []string
	summarizeIngressFilters(filters, &lines)
	return strings.Join(lines, "\n")
}
