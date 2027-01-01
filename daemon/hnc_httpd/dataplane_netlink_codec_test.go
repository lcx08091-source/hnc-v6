package main

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
)

// 即使前一个类可解析，结束帧报告失败或内核丢包时，也不得把部分结果当作完整快照。
func TestTCClassDumpRejectsFailedSnapshot(t *testing.T) {
	class := buildHTBClassUpsertMsg(7, 11, 0x10001, 0x10005, 125000, 0, 0, 0, 0, 3, 15.625)
	for _, tc := range []struct {
		name string
		kind uint16
		code int32
		want error
	}{
		{"正常结束", 3, 0, nil},
		{"结束帧报错", 3, -22, syscall.EINVAL},
		{"队列溢出", 4, 0, syscall.ENOBUFS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			end := make([]byte, 20)
			binary.LittleEndian.PutUint32(end, uint32(len(end)))
			binary.LittleEndian.PutUint16(end[4:], tc.kind)
			binary.LittleEndian.PutUint32(end[8:], 7)
			binary.LittleEndian.PutUint32(end[16:], uint32(tc.code))
			got, err := parseTCClassDumpMsgs(append(class, end...), 11)
			if !errors.Is(err, tc.want) {
				t.Fatalf("错误为 %v，预期 %v", err, tc.want)
			}
			if tc.want != nil && got != nil {
				t.Fatalf("失败时返回了部分统计 %+v", got)
			}
			if tc.want == nil && got["1:5"].RateKbit != 1000 {
				t.Fatalf("缺少完整的类统计 %+v", got)
			}
		})
	}
}
