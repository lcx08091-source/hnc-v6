package neigh

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
)

// 直接在报文中设置 Linux UAPI 标志，避免测试和解析器共用错误的位掩码。
func flags620(msg []byte, flags uint16) []byte {
	b := append([]byte(nil), msg...)
	binary.LittleEndian.PutUint16(b[6:8], flags)
	return b
}

func TestNeigh620RejectIncompleteDump(t *testing.T) {
	entry := neighMsg(rtmNewNeigh, 7, NUDStale, "192.0.2.10", "02:00:00:00:00:10")
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"interrupted_data", flags620(entry, 0x12)},
		{"interrupted_middle", cat(entry, flags620(entry, 0x12), doneMsg)},
		{"interrupted_done", cat(entry, flags620(doneMsg, 0x12))},
		{"interrupted_empty", flags620(nlmsg(nlMsgDone, nil), 0x10)},
		{"done_negative", cat(entry, nlmsg(nlMsgDone, []byte{0xfb, 0xff, 0xff, 0xff}))},
		{"done_positive", nlmsg(nlMsgDone, []byte{1, 0, 0, 0})},
		{"done_one_byte", cat(entry, nlmsg(nlMsgDone, []byte{0}))},
		{"done_two_bytes", nlmsg(nlMsgDone, []byte{0, 0})},
		{"done_three_bytes", nlmsg(nlMsgDone, []byte{0, 0, 0})},
		{"done_overlong", cat(entry, nlmsg(nlMsgDone, make([]byte, 8)))},
		{"overrun", cat(entry, nlmsg(syscall.NLMSG_OVERRUN, nil), doneMsg)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			es, done, err := ParseMsgs(tc.data)
			if err == nil || done || es != nil {
				t.Fatalf("incomplete dump exposed %d entries, done=%v err=%v", len(es), done, err)
			}
			if tc.name == "overrun" && !errors.Is(err, syscall.ENOBUFS) {
				t.Fatalf("overrun must signal resynchronization: %v", err)
			}
		})
	}
}

func TestNeigh620ValidDoneAndNotifications(t *testing.T) {
	// 正常的新增、删除通知不带 DONE。过滤后的多段转储允许两种成功终止格式。
	add := neighMsg(rtmNewNeigh, 7, NUDReachable, "192.0.2.10", "02:00:00:00:00:10")
	del := neighMsg(rtmDelNeigh, 7, NUDFailed, "192.0.2.10", "")
	es, done, err := ParseMsgs(cat(add, del))
	if err != nil || done || len(es) != 2 || !es[0].Usable() || !es[1].Deleted {
		t.Fatalf("bad notifications: entries=%d done=%v err=%v", len(es), done, err)
	}
	for _, end := range [][]byte{nlmsg(nlMsgDone, nil), doneMsg} {
		es, done, err := ParseMsgs(cat(flags620(add, 0x22), flags620(end, 0x02)))
		if err != nil || !done || len(es) != 1 || !es[0].Usable() {
			t.Fatalf("bad dump terminator size %d: entries=%d done=%v err=%v", len(end), len(es), done, err)
		}
	}
}
