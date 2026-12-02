// Package dataplan 根据已观测的内核状态计算限速差异。
package dataplan

// DeviceClassMinor 与 tc_manager 的设备槽位映射一致。
func DeviceClassMinor(markID int) uint16 {
	switch {
	case markID < 1 || markID > 99:
		return 0
	case markID == 1:
		return 0x0100 // 为根类 1:1 保留槽位
	default:
		return uint16(markID/10)<<4 | uint16(markID%10)
	}
}

// MissingClass 返回期望存在但未观测到的设备类。发现一个即足以请求恢复。
func MissingClass(wanted []uint32, observed map[uint32]bool) bool {
	for _, handle := range wanted {
		if !observed[handle] {
			return true
		}
	}
	return false
}
